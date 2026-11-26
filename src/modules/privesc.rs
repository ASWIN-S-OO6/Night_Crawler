//! Pure-Rust local privilege-escalation surface enumeration.
//!
//! This module performs the local-host portion of a LinPEAS-style review.
//! It is deliberately read-only: it reads filesystem metadata and file
//! contents, but never executes a discovered program and never invokes an
//! external helper such as `find`, `getcap`, or `sudo`.
//!
//! Every reported finding includes the concrete local artifact that caused
//! it. Checks are bounded so that a hostile or unusually large filesystem
//! cannot make the enumeration unbounded.

use crate::types::{PrivEscFinding, PrivEscResults, Severity};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const MAX_SUDOERS_FILES: usize = 256;
const MAX_SPECIAL_SCAN_ENTRIES: usize = 25_000;
const MAX_SPECIAL_FILES_INSPECTED: usize = 100;
const MAX_SPECIAL_FINDINGS: usize = 100;
const MAX_SPECIAL_DEPTH: usize = 8;
const MAX_ETC_CONFIG_ENTRIES: usize = 2_000;
const MAX_ETC_CONFIG_DEPTH: usize = 5;
const MAX_CRON_FILES: usize = 512;
const MAX_SYSTEMD_UNITS: usize = 1_000;

/// Enumerate the local host's privilege-escalation surface.
///
/// The blocking filesystem work is moved to Tokio's blocking thread pool so
/// the async API does not stall an async runtime worker.
pub async fn privesc_enum() -> PrivEscResults {
    match tokio::task::spawn_blocking(privesc_enum_blocking).await {
        Ok(results) => results,
        Err(error) => {
            let mut results = PrivEscResults::default();
            results.host = non_unix_hostname();
            results.os = if cfg!(windows) { "windows" } else { "unknown" }.to_string();
            results.current_privilege = non_unix_privilege();
            results.notes.push(format!(
                "local privilege-escalation enumeration did not complete: blocking task failed: {error}"
            ));
            results
        }
    }
}

#[cfg(unix)]
fn privesc_enum_blocking() -> PrivEscResults {
    enumerate_unix()
}

#[cfg(not(unix))]
fn privesc_enum_blocking() -> PrivEscResults {
    let mut results = PrivEscResults::default();
    results.host = non_unix_hostname();
    results.os = if cfg!(windows) { "windows" } else { "unknown" }.to_string();
    results.current_privilege = non_unix_privilege();
    results.notes.push(
        "local privilege-escalation enumeration is implemented for Unix hosts; this host was not enumerated"
            .to_string(),
    );
    results
}

fn non_unix_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn non_unix_privilege() -> String {
    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());
    format!("username={username}")
}

// ---------------------------------------------------------------------------
// Local context and identity
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[derive(Debug)]
struct DirectoryInfo {
    users_by_uid: HashMap<u32, String>,
    groups_by_gid: HashMap<u32, String>,
    group_gids_by_name: HashMap<String, u32>,
}

#[cfg(unix)]
#[derive(Debug)]
struct UnixContext {
    host: String,
    uid: u32,
    gid: u32,
    euid: u32,
    egid: u32,
    supplementary_groups: Vec<u32>,
    cap_eff: u64,
    status: HashMap<String, String>,
    directory: DirectoryInfo,
}

#[cfg(unix)]
impl UnixContext {
    fn user_name(&self, uid: u32) -> String {
        self.directory
            .users_by_uid
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }

    fn group_name(&self, gid: u32) -> String {
        self.directory
            .groups_by_gid
            .get(&gid)
            .cloned()
            .unwrap_or_else(|| gid.to_string())
    }

    fn is_in_group(&self, gid: u32) -> bool {
        self.egid == gid || self.supplementary_groups.contains(&gid)
    }

    fn privilege_description(&self) -> String {
        let mut groups = self.supplementary_groups.clone();
        groups.push(self.egid);
        groups.sort_unstable();
        groups.dedup();
        let group_text = groups
            .iter()
            .map(|gid| format!("{gid}({})", self.group_name(*gid)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "uid={}({}) euid={}({}) gid={}({}) egid={}({}) groups={} CapEff={:016x} [{}]",
            self.uid,
            self.user_name(self.uid),
            self.euid,
            self.user_name(self.euid),
            self.gid,
            self.group_name(self.gid),
            self.egid,
            self.group_name(self.egid),
            group_text,
            self.cap_eff,
            decode_capabilities(self.cap_eff).join(",")
        )
    }
}

#[cfg(unix)]
fn enumerate_unix() -> PrivEscResults {
    let context = load_unix_context();
    let mut results = PrivEscResults::default();
    results.host = context.host.clone();
    results.os = if cfg!(target_os = "linux") {
        "linux".to_string()
    } else {
        "unix".to_string()
    };
    results.current_privilege = context.privilege_description();

    mark_check(&mut results, "current_identity");
    mark_check(&mut results, "capabilities");
    let (cap_findings, cap_notes) = check_capabilities(&context);
    results.findings.extend(cap_findings);
    results.notes.extend(cap_notes);

    mark_check(&mut results, "sudo_nopasswd");
    let (sudo_findings, sudo_notes) = check_sudo_nopasswd(&context);
    results.findings.extend(sudo_findings);
    results.notes.extend(sudo_notes);

    mark_check(&mut results, "sudo_writable");
    let (sudo_write_findings, sudo_write_notes) = check_sudoers_writable(&context);
    results.findings.extend(sudo_write_findings);
    results.notes.extend(sudo_write_notes);

    mark_check(&mut results, "suid_inventory");
    let (special_findings, special_notes) = check_suid_sgid(&context);
    results.findings.extend(special_findings);
    results.notes.extend(special_notes);

    // The standard library has no extended-attribute reader. Shelling out to
    // getcap would violate this module's pure-Rust/read-only boundary.
    results.notes.push(
        "file capabilities (getcap) were not enumerated: the Rust standard library exposes no xattr reader"
            .to_string(),
    );

    mark_check(&mut results, "cron_writable_target");
    let (cron_findings, cron_notes) = check_cron(&context);
    results.findings.extend(cron_findings);
    results.notes.extend(cron_notes);

    mark_check(&mut results, "systemd_writable_unit");
    mark_check(&mut results, "systemd_writable_exec");
    let (systemd_findings, systemd_notes) = check_systemd(&context);
    results.findings.extend(systemd_findings);
    results.notes.extend(systemd_notes);

    mark_check(&mut results, "writable_path_dirs");
    let (path_findings, path_notes) = check_path_directories(&context);
    results.findings.extend(path_findings);
    results.notes.extend(path_notes);

    mark_check(&mut results, "privileged_config_files");
    let (config_findings, config_notes) = scan_privileged_configs(&context);
    results.findings.extend(config_findings);
    results.notes.extend(config_notes);

    mark_check(&mut results, "docker_socket");
    let (docker_findings, docker_notes) = check_docker_socket(&context);
    results.findings.extend(docker_findings);
    results.notes.extend(docker_notes);

    mark_check(&mut results, "container_runtime");
    let (container_findings, container_notes) = check_container_runtime(&context);
    results.findings.extend(container_findings);
    results.notes.extend(container_notes);

    mark_check(&mut results, "userns");
    let (namespace_findings, namespace_notes) = check_user_namespaces(&context);
    results.findings.extend(namespace_findings);
    results.notes.extend(namespace_notes);

    mark_check(&mut results, "namespace_restrictions");
    let (restriction_findings, restriction_notes) = check_namespace_restrictions(&context);
    results.findings.extend(restriction_findings);
    results.notes.extend(restriction_notes);

    mark_check(&mut results, "sensitive_files");
    let (sensitive_findings, sensitive_notes) = check_sensitive_files(&context);
    results.findings.extend(sensitive_findings);
    results.notes.extend(sensitive_notes);

    results
}

#[cfg(unix)]
fn load_unix_context() -> UnixContext {
    let status_text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let status = parse_proc_status(&status_text);

    let uid_values = status
        .get("Uid")
        .map(|value| parse_u32_list(value))
        .unwrap_or_default();
    let gid_values = status
        .get("Gid")
        .map(|value| parse_u32_list(value))
        .unwrap_or_default();
    let supplementary_groups = status
        .get("Groups")
        .map(|value| parse_u32_list(value))
        .unwrap_or_default();
    let cap_eff = status
        .get("CapEff")
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .unwrap_or(0);

    // Linux exposes the effective ownership of /proc/<pid> through the
    // /proc/self symlink. This is the requested libc-free fallback when the
    // status file cannot be parsed.
    let (fallback_uid, fallback_gid) = fs::metadata("/proc/self")
        .map(|metadata| (metadata.uid(), metadata.gid()))
        .unwrap_or((u32::MAX, u32::MAX));

    let uid = uid_values.first().copied().unwrap_or(fallback_uid);
    let gid = gid_values.first().copied().unwrap_or(fallback_gid);
    let euid = uid_values.get(1).copied().unwrap_or(fallback_uid);
    let egid = gid_values.get(1).copied().unwrap_or(fallback_gid);

    let directory = load_directory_info();
    let host = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".to_string());

    UnixContext {
        host,
        uid,
        gid,
        euid,
        egid,
        supplementary_groups,
        cap_eff,
        status,
        directory,
    }
}

#[cfg(unix)]
fn load_directory_info() -> DirectoryInfo {
    let mut users_by_uid = HashMap::new();
    let mut groups_by_gid = HashMap::new();
    let mut group_gids_by_name = HashMap::new();

    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 {
                if let Ok(uid) = fields[2].parse::<u32>() {
                    users_by_uid.insert(uid, fields[0].to_string());
                }
            }
        }
    }

    if let Ok(groups) = fs::read_to_string("/etc/group") {
        for line in groups.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 {
                if let Ok(gid) = fields[2].parse::<u32>() {
                    groups_by_gid.insert(gid, fields[0].to_string());
                    group_gids_by_name.insert(fields[0].to_ascii_lowercase(), gid);
                }
            }
        }
    }

    DirectoryInfo {
        users_by_uid,
        groups_by_gid,
        group_gids_by_name,
    }
}

#[cfg(unix)]
fn mark_check(results: &mut PrivEscResults, name: &str) {
    if !results.checks_run.iter().any(|existing| existing == name) {
        results.checks_run.push(name.to_string());
    }
}

// ---------------------------------------------------------------------------
// Capability decoding and effective-capability findings
// ---------------------------------------------------------------------------

const CAP_CHOWN: u32 = 0;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_FOWNER: u32 = 3;
const CAP_FSETID: u32 = 4;
const CAP_KILL: u32 = 5;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const CAP_SETPCAP: u32 = 8;
const CAP_LINUX_IMMUTABLE: u32 = 9;
const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_NET_BROADCAST: u32 = 11;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
const CAP_IPC_LOCK: u32 = 14;
const CAP_IPC_OWNER: u32 = 15;
const CAP_SYS_MODULE: u32 = 16;
const CAP_SYS_RAWIO: u32 = 17;
const CAP_SYS_CHROOT: u32 = 18;
const CAP_SYS_PTRACE: u32 = 19;
const CAP_SYS_ADMIN: u32 = 20;
const CAP_SYS_BOOT: u32 = 21;
const CAP_SYS_NICE: u32 = 22;
const CAP_SYS_RESOURCE: u32 = 23;
const CAP_SYS_TIME: u32 = 24;
const CAP_SYS_TTY_CONFIG: u32 = 25;
const CAP_MKNOD: u32 = 26;
const CAP_LEASE: u32 = 27;
const CAP_AUDIT_WRITE: u32 = 28;
const CAP_AUDIT_CONTROL: u32 = 29;
const CAP_SETFCAP: u32 = 30;
const CAP_MAC_OVERRIDE: u32 = 31;
const CAP_MAC_ADMIN: u32 = 32;
const CAP_SYSLOG: u32 = 33;
const CAP_WAKE_ALARM: u32 = 34;
const CAP_BLOCK_SUSPEND: u32 = 35;
const CAP_AUDIT_READ: u32 = 36;
const CAP_PERFMON: u32 = 37;
const CAP_BPF: u32 = 38;
const CAP_CHECKPOINT_RESTORE: u32 = 39;

fn capability_name(bit: u32) -> Option<&'static str> {
    Some(match bit {
        CAP_CHOWN => "CAP_CHOWN",
        CAP_DAC_OVERRIDE => "CAP_DAC_OVERRIDE",
        CAP_DAC_READ_SEARCH => "CAP_DAC_READ_SEARCH",
        CAP_FOWNER => "CAP_FOWNER",
        CAP_FSETID => "CAP_FSETID",
        CAP_KILL => "CAP_KILL",
        CAP_SETGID => "CAP_SETGID",
        CAP_SETUID => "CAP_SETUID",
        CAP_SETPCAP => "CAP_SETPCAP",
        CAP_LINUX_IMMUTABLE => "CAP_LINUX_IMMUTABLE",
        CAP_NET_BIND_SERVICE => "CAP_NET_BIND_SERVICE",
        CAP_NET_BROADCAST => "CAP_NET_BROADCAST",
        CAP_NET_ADMIN => "CAP_NET_ADMIN",
        CAP_NET_RAW => "CAP_NET_RAW",
        CAP_IPC_LOCK => "CAP_IPC_LOCK",
        CAP_IPC_OWNER => "CAP_IPC_OWNER",
        CAP_SYS_MODULE => "CAP_SYS_MODULE",
        CAP_SYS_RAWIO => "CAP_SYS_RAWIO",
        CAP_SYS_CHROOT => "CAP_SYS_CHROOT",
        CAP_SYS_PTRACE => "CAP_SYS_PTRACE",
        CAP_SYS_ADMIN => "CAP_SYS_ADMIN",
        CAP_SYS_BOOT => "CAP_SYS_BOOT",
        CAP_SYS_NICE => "CAP_SYS_NICE",
        CAP_SYS_RESOURCE => "CAP_SYS_RESOURCE",
        CAP_SYS_TIME => "CAP_SYS_TIME",
        CAP_SYS_TTY_CONFIG => "CAP_SYS_TTY_CONFIG",
        CAP_MKNOD => "CAP_MKNOD",
        CAP_LEASE => "CAP_LEASE",
        CAP_AUDIT_WRITE => "CAP_AUDIT_WRITE",
        CAP_AUDIT_CONTROL => "CAP_AUDIT_CONTROL",
        CAP_SETFCAP => "CAP_SETFCAP",
        CAP_MAC_OVERRIDE => "CAP_MAC_OVERRIDE",
        CAP_MAC_ADMIN => "CAP_MAC_ADMIN",
        CAP_SYSLOG => "CAP_SYSLOG",
        CAP_WAKE_ALARM => "CAP_WAKE_ALARM",
        CAP_BLOCK_SUSPEND => "CAP_BLOCK_SUSPEND",
        CAP_AUDIT_READ => "CAP_AUDIT_READ",
        CAP_PERFMON => "CAP_PERFMON",
        CAP_BPF => "CAP_BPF",
        CAP_CHECKPOINT_RESTORE => "CAP_CHECKPOINT_RESTORE",
        _ => return None,
    })
}

fn decode_capabilities(mask: u64) -> Vec<&'static str> {
    let mut names = Vec::new();
    for bit in 0u32..=63 {
        if mask & (1u64 << bit) != 0 {
            if let Some(name) = capability_name(bit) {
                names.push(name);
            }
        }
    }
    names
}

#[cfg(unix)]
fn check_capabilities(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();

    if !context.status.contains_key("CapEff") {
        notes.push(
            "effective capability enumeration was not completed: /proc/self/status did not contain CapEff"
                .to_string(),
        );
        return (findings, notes);
    }

    let decoded = decode_capabilities(context.cap_eff);
    let dangerous: Vec<(&str, &str, &str)> = Vec::new();
    let mut dangerous = dangerous;
    if context.cap_eff & (1u64 << CAP_SYS_ADMIN) != 0 {
        dangerous.push((
            "cap_sys_admin",
            "CAP_SYS_ADMIN is effective",
            "CAP_SYS_ADMIN grants a very broad set of kernel and namespace operations and is a high-impact local privilege-escalation primitive.",
        ));
    }
    if context.cap_eff & (1u64 << CAP_DAC_OVERRIDE) != 0 {
        dangerous.push((
            "cap_dac_override",
            "CAP_DAC_OVERRIDE is effective",
            "CAP_DAC_OVERRIDE bypasses discretionary read and write permission checks and can expose privileged files.",
        ));
    }

    for (id, title, description) in dangerous {
        findings.push(PrivEscFinding {
            id: id.to_string(),
            title: title.to_string(),
            severity: Severity::High,
            confidence: "CONFIRMED".to_string(),
            category: "capabilities".to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "/proc/self/status: CapEff: {:016x}; decoded effective capabilities: {}",
                context.cap_eff,
                decoded.join(",")
            ),
            description: description.to_string(),
            remediation: "Remove the capability from the current process or owning service unless it is explicitly required, and grant only the narrowest capability needed.".to_string(),
            mitre: Some("T1548".to_string()),
            cwe: Some("CWE-250".to_string()),
        });
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// sudoers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct SudoersRule {
    principal: String,
    commands: Vec<String>,
}

fn parse_sudoers_rule(line: &str) -> Option<SudoersRule> {
    let without_comment = strip_sudoers_comment(line);
    let trimmed = without_comment.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("Defaults")
        || trimmed.starts_with("User_Alias")
        || trimmed.starts_with("Runas_Alias")
        || trimmed.starts_with("Host_Alias")
        || trimmed.starts_with("Cmnd_Alias")
    {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search_from = 0usize;
    let mut tag_start = None;
    let mut colon = None;

    while search_from < bytes.len() {
        let relative = lower[search_from..].find("nopasswd")?;
        let start = search_from + relative;
        let end = start + "nopasswd".len();
        let before_ok = start == 0 || !is_identifier_byte(bytes[start - 1]);
        let after_ok = end >= bytes.len() || !is_identifier_byte(bytes[end]);
        if before_ok && after_ok {
            let mut cursor = end;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b':' {
                tag_start = Some(start);
                colon = Some(cursor);
                break;
            }
        }
        search_from = end;
    }

    let tag_start = tag_start?;
    let colon = colon?;
    let prefix = trimmed[..tag_start].trim();
    if !prefix.contains('=') {
        return None;
    }
    let principal = prefix.split_whitespace().next()?.to_string();
    if principal.is_empty() {
        return None;
    }

    let command_text = &trimmed[colon + 1..];
    let mut commands = Vec::new();
    for segment in command_text.split(',') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        if starts_with_passwd_tag(segment) {
            break;
        }
        commands.push(segment.to_string());
    }
    if commands.is_empty() {
        return None;
    }

    Some(SudoersRule {
        principal,
        commands,
    })
}

fn starts_with_passwd_tag(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    for tag in ["nopasswd", "passwd"] {
        if lower.starts_with(tag) {
            let after = &lower[tag.len()..];
            if after.trim_start().starts_with(':') {
                return true;
            }
        }
    }
    false
}

fn strip_sudoers_comment(line: &str) -> String {
    let mut output = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if escaped {
            output.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' && quote != Some('\'') {
            output.push(character);
            escaped = true;
            continue;
        }
        match quote {
            Some(q) => {
                output.push(character);
                if character == q {
                    quote = None;
                }
            }
            None => {
                if character == '\'' || character == '"' {
                    quote = Some(character);
                    output.push(character);
                } else if character == '#' {
                    break;
                } else {
                    output.push(character);
                }
            }
        }
    }
    output
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

#[cfg(unix)]
fn collect_sudoers_sources() -> (Vec<PathBuf>, Vec<String>) {
    let mut sources = Vec::new();
    let mut notes = Vec::new();
    let sudoers = PathBuf::from("/etc/sudoers");
    if sudoers.exists() {
        sources.push(sudoers);
    } else {
        notes
            .push("sudoers enumeration was not completed: /etc/sudoers does not exist".to_string());
    }

    let sudoers_dir = PathBuf::from("/etc/sudoers.d");
    match fs::read_dir(&sudoers_dir) {
        Ok(entries) => {
            let mut paths = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                match fs::metadata(&path) {
                    Ok(metadata) if metadata.is_file() => paths.push(path),
                    Ok(_) => {}
                    Err(error) => notes.push(format!(
                        "sudoers source could not be inspected: {}: {error}",
                        path.display()
                    )),
                }
            }
            paths.sort();
            if paths.len() > MAX_SUDOERS_FILES {
                notes.push(format!(
                    "sudoers file count reached the {MAX_SUDOERS_FILES}-file cap; remaining files under /etc/sudoers.d were not inspected"
                ));
                paths.truncate(MAX_SUDOERS_FILES);
            }
            sources.extend(paths);
        }
        Err(error) => notes.push(format!(
            "sudoers enumeration was not completed: /etc/sudoers.d is not readable: {error}"
        )),
    }

    (sources, notes)
}

#[cfg(unix)]
fn check_sudo_nopasswd(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let (sources, mut notes) = collect_sudoers_sources();
    let mut findings = Vec::new();
    let mut readable_sources = 0usize;

    for source in sources {
        let content = match fs::read_to_string(&source) {
            Ok(content) => content,
            Err(error) => {
                notes.push(format!(
                    "sudoers enumeration was not completed for {}: {error}",
                    source.display()
                ));
                continue;
            }
        };
        readable_sources += 1;
        for (index, line) in content.lines().enumerate() {
            let Some(rule) = parse_sudoers_rule(line) else {
                continue;
            };
            let grants_all = rule
                .commands
                .iter()
                .any(|command| command.trim().eq_ignore_ascii_case("ALL"));
            findings.push(PrivEscFinding {
                id: "sudo_nopasswd".to_string(),
                title: format!("{} can run sudo without a password", rule.principal),
                severity: if grants_all { Severity::Critical } else { Severity::High },
                confidence: "CONFIRMED".to_string(),
                category: "sudo".to_string(),
                asset: context.host.clone(),
                evidence: format!(
                    "{}:{}: {}",
                    source.display(),
                    index + 1,
                    line.trim_end()
                ),
                description: format!(
                    "The sudoers rule grants principal {} passwordless execution of: {}. A user matching this principal can invoke the listed command without supplying a password.",
                    rule.principal,
                    rule.commands.join(", ")
                ),
                remediation: "Remove NOPASSWD unless the passwordless command is strictly required; otherwise restrict the command list, use a dedicated helper, and require authentication.".to_string(),
                mitre: Some("T1548.003".to_string()),
                cwe: Some("CWE-250".to_string()),
            });
        }
    }

    if readable_sources == 0 {
        notes.push(
            "sudo NOPASSWD enumeration did not inspect any readable sudoers source".to_string(),
        );
    }
    (findings, notes)
}

#[cfg(unix)]
fn check_sudoers_writable(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let (sources, mut notes) = collect_sudoers_sources();
    let mut findings = Vec::new();
    let mut checked_files = HashSet::new();
    let mut checked_directories = HashSet::new();

    for source in sources {
        if checked_files.insert(source.clone()) {
            match fs::metadata(&source) {
                Ok(metadata) => {
                    if let Some(reason) = writability_reason(
                        metadata.permissions().mode(),
                        metadata.uid(),
                        metadata.gid(),
                        context.euid,
                        context.egid,
                        &context.supplementary_groups,
                    ) {
                        findings.push(writable_artifact_finding(
                            context,
                            "sudo_writable",
                            "A sudoers file is writable by the current principal",
                            &source,
                            &metadata,
                            &reason,
                            "sudo",
                            "Changing a sudoers file can inject a passwordless rule or alter a privileged command.",
                            "Restore root ownership and non-writable permissions (normally 0440), and protect the containing directory from unprivileged writes.",
                        ));
                    }
                }
                Err(error) => notes.push(format!(
                    "sudoers writability check was not completed for {}: {error}",
                    source.display()
                )),
            }
        }

        if let Some(parent) = source.parent() {
            if checked_directories.insert(parent.to_path_buf()) {
                match fs::metadata(parent) {
                    Ok(metadata) => {
                        if let Some(reason) = writability_reason(
                            metadata.permissions().mode(),
                            metadata.uid(),
                            metadata.gid(),
                            context.euid,
                            context.egid,
                            &context.supplementary_groups,
                        ) {
                            findings.push(writable_artifact_finding(
                                context,
                                "sudo_writable",
                                "A sudoers containing directory is writable by the current principal",
                                parent,
                                &metadata,
                                &reason,
                                "sudo",
                                "An unprivileged user can create or replace a sudoers include file, which can inject a passwordless rule.",
                                "Restore root ownership and non-writable permissions on the directory, and keep sudoers include files root-controlled.",
                            ));
                        }
                    }
                    Err(error) => notes.push(format!(
                        "sudoers directory writability check was not completed for {}: {error}",
                        parent.display()
                    )),
                }
            }
        }
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// SUID/SGID binaries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProgramClass {
    Interpreter,
    ShellEscape,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgramMatch {
    program: String,
    class: ProgramClass,
    evidence: String,
}

#[derive(Debug, Clone)]
struct FileState {
    path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Default)]
struct SpecialScan {
    files: Vec<(FileState, Option<ProgramMatch>)>,
    entries_seen: usize,
    hit_entry_cap: bool,
    hit_inspection_cap: bool,
    missing_roots: Vec<PathBuf>,
    unreadable_directories: Vec<PathBuf>,
    unreadable_files: Vec<PathBuf>,
}

fn extract_printable_strings(data: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = Vec::new();
    for &byte in data {
        if (0x20..=0x7e).contains(&byte) {
            current.push(byte);
        } else {
            if current.len() >= 3 {
                strings.push(String::from_utf8_lossy(&current).into_owned());
            }
            current.clear();
        }
    }
    if current.len() >= 3 {
        strings.push(String::from_utf8_lossy(&current).into_owned());
    }
    strings
}

fn has_exact_token(text: &str, wanted: &str) -> bool {
    text.split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .any(|token| token.eq_ignore_ascii_case(wanted))
}

fn classify_program(data: &[u8]) -> Option<ProgramMatch> {
    let first_line_end = data
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(data.len());
    let first_line = String::from_utf8_lossy(&data[..first_line_end]);
    if first_line.starts_with("#!") {
        let interpreter_text = first_line.trim_start_matches("#!").trim();
        let mut candidates = shell_words(interpreter_text);
        if candidates
            .first()
            .map(|word| Path::new(word).file_name().and_then(|name| name.to_str()) == Some("env"))
            .unwrap_or(false)
        {
            candidates.remove(0);
        }
        for candidate in candidates {
            let basename = Path::new(&candidate)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let program = match basename.as_str() {
                "sh" | "bash" | "dash" | "ksh" | "zsh" => basename.clone(),
                "python" | "python2" | "python3" => basename.clone(),
                "perl" | "ruby" | "awk" | "gawk" => basename.clone(),
                "busybox" => basename.clone(),
                _ => continue,
            };
            return Some(ProgramMatch {
                program,
                class: ProgramClass::Interpreter,
                evidence: first_line.clone().into_owned(),
            });
        }
    }

    let strings = extract_printable_strings(data);
    for string in &strings {
        if string.contains("BusyBox") {
            return Some(ProgramMatch {
                program: "busybox".to_string(),
                class: ProgramClass::Interpreter,
                evidence: string.clone(),
            });
        }
    }

    let interpreters = [
        "sh", "bash", "dash", "ksh", "zsh", "python", "python2", "python3", "perl", "ruby", "awk",
        "gawk", "busybox",
    ];
    let shell_escape = [
        "find", "vim", "vi", "nano", "less", "more", "tar", "zip", "env", "nmap", "docker",
        "pkexec", "sudo", "su",
    ];

    for program in interpreters {
        if let Some(string) = strings
            .iter()
            .find(|string| has_exact_token(string, program))
        {
            return Some(ProgramMatch {
                program: program.to_string(),
                class: ProgramClass::Interpreter,
                evidence: string.clone(),
            });
        }
    }
    for program in shell_escape {
        if let Some(string) = strings
            .iter()
            .find(|string| has_exact_token(string, program))
        {
            return Some(ProgramMatch {
                program: program.to_string(),
                class: ProgramClass::ShellEscape,
                evidence: string.clone(),
            });
        }
    }

    None
}

fn shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut started = false;

    for character in input.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            started = true;
            continue;
        }
        if character == '\\' && quote != Some('\'') {
            escaped = true;
            started = true;
            continue;
        }
        match quote {
            Some(q) => {
                if character == q {
                    quote = None;
                } else {
                    current.push(character);
                }
                started = true;
            }
            None => {
                if character == '\'' || character == '"' {
                    quote = Some(character);
                    started = true;
                } else if character.is_whitespace() {
                    if started {
                        words.push(std::mem::take(&mut current));
                        started = false;
                    }
                } else {
                    current.push(character);
                    started = true;
                }
            }
        }
    }
    if started {
        words.push(current);
    }
    words
}

#[cfg(unix)]
fn scan_special_files(roots: &[PathBuf]) -> SpecialScan {
    let mut scan = SpecialScan::default();
    let mut canonical_roots = HashSet::new();

    for root in roots {
        let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if !canonical_roots.insert(canonical) {
            continue;
        }
        if !root.exists() {
            scan.missing_roots.push(root.clone());
            continue;
        }
        walk_special_directory(root, 0, &mut scan);
        if scan.hit_entry_cap || scan.hit_inspection_cap {
            break;
        }
    }

    scan
}

#[cfg(unix)]
fn walk_special_directory(directory: &Path, depth: usize, scan: &mut SpecialScan) {
    if scan.hit_entry_cap || scan.hit_inspection_cap || depth > MAX_SPECIAL_DEPTH {
        return;
    }
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => {
            scan.unreadable_directories.push(directory.to_path_buf());
            return;
        }
    };

    for entry in entries {
        if scan.entries_seen >= MAX_SPECIAL_SCAN_ENTRIES {
            scan.hit_entry_cap = true;
            return;
        }
        scan.entries_seen += 1;

        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        let path = entry.path();
        if file_type.is_dir() {
            walk_special_directory(&path, depth + 1, scan);
            if scan.hit_entry_cap || scan.hit_inspection_cap {
                return;
            }
        } else if file_type.is_file() {
            let metadata = match fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => {
                    scan.unreadable_files.push(path);
                    continue;
                }
            };
            let mode = metadata.permissions().mode();
            if mode & (0o4000 | 0o2000) == 0 {
                continue;
            }
            if scan.files.len() >= MAX_SPECIAL_FILES_INSPECTED {
                scan.hit_inspection_cap = true;
                return;
            }
            let program = match read_program_match(&path) {
                Ok(program) => program,
                Err(_) => {
                    scan.unreadable_files.push(path.clone());
                    None
                }
            };
            scan.files.push((
                FileState {
                    path,
                    mode,
                    uid: metadata.uid(),
                    gid: metadata.gid(),
                },
                program,
            ));
        }
    }
}

#[cfg(unix)]
fn read_program_match(path: &Path) -> std::io::Result<Option<ProgramMatch>> {
    let mut file = File::open(path)?;
    let mut data = vec![0u8; 512];
    let count = file.read(&mut data)?;
    data.truncate(count);
    Ok(classify_program(&data))
}

#[cfg(unix)]
fn check_suid_sgid(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let roots = [
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/sbin"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/local/sbin"),
        PathBuf::from("/opt"),
        PathBuf::from("/snap/bin"),
    ];
    let scan = scan_special_files(&roots);
    let mut findings = Vec::new();
    let mut notes = Vec::new();

    if !scan.missing_roots.is_empty() {
        notes.push(format!(
            "SUID/SGID scan roots not present and therefore not inspected: {}",
            scan.missing_roots
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if scan.hit_entry_cap {
        notes.push(format!(
            "SUID/SGID filesystem walk stopped at the {MAX_SPECIAL_SCAN_ENTRIES}-entry cap; remaining entries were not inspected"
        ));
    }
    if scan.hit_inspection_cap {
        notes.push(format!(
            "SUID/SGID inspection stopped at the {MAX_SPECIAL_FILES_INSPECTED}-file cap; remaining setuid/setgid files were not inspected"
        ));
    }
    if !scan.unreadable_directories.is_empty() {
        notes.push(format!(
            "{} SUID/SGID scan directories were not readable: {}",
            scan.unreadable_directories.len(),
            scan.unreadable_directories
                .iter()
                .take(10)
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !scan.unreadable_files.is_empty() {
        notes.push(format!(
            "{} SUID/SGID files could not be read for program identification: {}",
            scan.unreadable_files.len(),
            scan.unreadable_files
                .iter()
                .take(10)
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let mut root_suid = Vec::new();
    let mut root_sgid = Vec::new();
    let mut individual_findings = 0usize;

    for (state, program) in &scan.files {
        let is_suid = state.mode & 0o4000 != 0;
        let is_sgid = state.mode & 0o2000 != 0;
        let root_owned = state.uid == 0;

        if is_suid && root_owned {
            root_suid.push(format!(
                "{} mode={} uid={} gid={}",
                state.path.display(),
                format_mode(state.mode),
                state.uid,
                state.gid
            ));
        }
        if is_sgid && root_owned {
            root_sgid.push(format!(
                "{} mode={} uid={} gid={}",
                state.path.display(),
                format_mode(state.mode),
                state.uid,
                state.gid
            ));
        }

        if individual_findings >= MAX_SPECIAL_FINDINGS {
            continue;
        }
        let Some(program) = program else {
            if !root_owned && (is_suid || is_sgid) {
                let (id, title, category) = if is_suid {
                    (
                        "suid_non_root",
                        "A non-root-owned setuid executable grants elevated execution",
                        "suid",
                    )
                } else {
                    (
                        "sgid_non_root",
                        "A non-root-owned setgid executable grants elevated group execution",
                        "sgid",
                    )
                };
                findings.push(PrivEscFinding {
                    id: id.to_string(),
                    title: title.to_string(),
                    severity: Severity::Medium,
                    confidence: "CONFIRMED".to_string(),
                    category: category.to_string(),
                    asset: context.host.clone(),
                    evidence: special_file_evidence(context, state),
                    description: "The setuid/setgid bit is set on a file not owned by root, so ownership of the file can be used to influence privileged execution.".to_string(),
                    remediation: "Remove the setuid/setgid bit or restore root ownership and a reviewed safe execution context.".to_string(),
                    mitre: Some("T1548.001".to_string()),
                    cwe: Some("CWE-732".to_string()),
                });
                individual_findings += 1;
            }
            continue;
        };

        let severity = match program.class {
            ProgramClass::Interpreter => Severity::High,
            ProgramClass::ShellEscape => Severity::Medium,
        };
        let (id, title, category) = if is_suid {
            if root_owned {
                (
                    "suid_root",
                    format!("Root-owned setuid {} permits shell escape", program.program),
                    "suid",
                )
            } else {
                (
                    "suid_non_root",
                    format!(
                        "Non-root-owned setuid {} permits shell escape",
                        program.program
                    ),
                    "suid",
                )
            }
        } else if root_owned {
            (
                "sgid_root",
                format!(
                    "Root-owned setgid {} permits group-privileged execution",
                    program.program
                ),
                "sgid",
            )
        } else {
            (
                "sgid_non_root",
                format!(
                    "Non-root-owned setgid {} permits group-privileged execution",
                    program.program
                ),
                "sgid",
            )
        };

        findings.push(PrivEscFinding {
            id: id.to_string(),
            title: title.to_string(),
            severity,
            confidence: "CONFIRMED".to_string(),
            category: category.to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "{}; program evidence: {}",
                special_file_evidence(context, state),
                program.evidence
            ),
            description: format!(
                "The executable has a setuid/setgid bit and its first 512 bytes identify {} as {}. Executing it with the elevated identity can provide a shell or arbitrary command execution.",
                program.program,
                match program.class {
                    ProgramClass::Interpreter => "an interpreter",
                    ProgramClass::ShellEscape => "a shell-escape-capable program",
                }
            ),
            remediation: "Remove unnecessary setuid/setgid bits, or replace the executable with a maintained package configuration that does not grant an interactive shell or arbitrary command execution.".to_string(),
            mitre: Some("T1548.001".to_string()),
            cwe: Some("CWE-732".to_string()),
        });
        individual_findings += 1;
    }

    if individual_findings >= MAX_SPECIAL_FINDINGS {
        notes.push(format!(
            "SUID/SGID finding reporting reached the {MAX_SPECIAL_FINDINGS}-finding cap; additional matching files were not reported individually"
        ));
    }

    if !root_suid.is_empty() {
        findings.push(PrivEscFinding {
            id: "suid_inventory".to_string(),
            title: "Root-owned setuid executable inventory".to_string(),
            severity: Severity::Low,
            confidence: "CONFIRMED".to_string(),
            category: "suid".to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "{} root-owned setuid file(s) observed: {}",
                root_suid.len(),
                root_suid.join("; ")
            ),
            description: "The root-owned setuid inventory is recorded so that unusual additions can be reviewed. A setuid file is only escalated above this inventory when its contents provide a shell-escape or interpreter path.".to_string(),
            remediation: "Keep the setuid inventory minimal, review every entry against the distribution package set, and remove stale or unnecessary setuid bits.".to_string(),
            mitre: Some("T1548.001".to_string()),
            cwe: None,
        });
    }

    if !root_sgid.is_empty() {
        findings.push(PrivEscFinding {
            id: "sgid_inventory".to_string(),
            title: "Root-owned setgid executable inventory".to_string(),
            severity: Severity::Low,
            confidence: "CONFIRMED".to_string(),
            category: "sgid".to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "{} root-owned setgid file(s) observed: {}",
                root_sgid.len(),
                root_sgid.join("; ")
            ),
            description: "The root-owned setgid inventory is recorded for review; individual group-privileged shell-escape programs are reported separately.".to_string(),
            remediation: "Keep the setgid inventory minimal and remove stale or unnecessary setgid bits.".to_string(),
            mitre: Some("T1548.001".to_string()),
            cwe: None,
        });
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// Cron
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct CronCommand {
    executable: String,
    arguments: Vec<String>,
}

fn extract_cron_command(line: &str, system_style: bool) -> Option<CronCommand> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    let command_start = if tokens[0].starts_with('@') {
        if system_style {
            2
        } else {
            1
        }
    } else {
        if system_style {
            6
        } else {
            5
        }
    };
    if tokens.len() <= command_start {
        return None;
    }

    let command_text = tokens[command_start..].join(" ");
    let words = shell_words(&command_text);
    let mut index = 0usize;
    while index < words.len() && is_environment_assignment(&words[index]) {
        index += 1;
    }
    if index >= words.len() {
        return None;
    }
    Some(CronCommand {
        executable: words[index].clone(),
        arguments: words[index + 1..].to_vec(),
    })
}

fn is_environment_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
        }
        None => false,
    }
}

fn path_candidates(command: &CronCommand) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut words = vec![command.executable.clone()];
    words.extend(command.arguments.iter().cloned());
    for word in words {
        for fragment in word.split_whitespace() {
            let fragment = fragment.trim_matches(|character: char| {
                matches!(
                    character,
                    ';' | ',' | '(' | ')' | '\'' | '"' | '|' | '&' | '<' | '>'
                )
            });
            let candidate = if fragment.starts_with('/') {
                Some(fragment)
            } else if let Some((_, value)) = fragment.split_once('=') {
                if value.starts_with('/') {
                    Some(value)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(candidate) = candidate {
                if !candidates.iter().any(|existing| existing == candidate) {
                    candidates.push(candidate.to_string());
                }
            }
        }
    }
    candidates
}

fn basename_is_dangerous_cron_command(command: &str) -> bool {
    let basename = Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        basename.as_str(),
        "tar"
            | "cp"
            | "awk"
            | "sed"
            | "python"
            | "python2"
            | "python3"
            | "perl"
            | "ruby"
            | "nc"
            | "curl"
            | "wget"
            | "chmod"
    )
}

#[cfg(unix)]
#[derive(Debug)]
struct CronSource {
    path: PathBuf,
    system_style: bool,
    content: String,
}

#[cfg(unix)]
fn collect_cron_sources() -> (Vec<CronSource>, Vec<String>) {
    let mut sources = Vec::new();
    let mut notes = Vec::new();

    let crontab = PathBuf::from("/etc/crontab");
    match fs::read_to_string(&crontab) {
        Ok(content) => sources.push(CronSource {
            path: crontab,
            system_style: true,
            content,
        }),
        Err(error) => notes.push(format!(
            "cron enumeration was not completed: /etc/crontab is not readable: {error}"
        )),
    }

    let cron_d = PathBuf::from("/etc/cron.d");
    match fs::read_dir(&cron_d) {
        Ok(entries) => {
            let mut paths = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                match fs::metadata(&path) {
                    Ok(metadata) if metadata.is_file() => paths.push(path),
                    Ok(_) => {}
                    Err(error) => notes.push(format!(
                        "cron source could not be inspected: {}: {error}",
                        path.display()
                    )),
                }
            }
            paths.sort();
            for path in paths.into_iter().take(MAX_CRON_FILES) {
                match fs::read_to_string(&path) {
                    Ok(content) => sources.push(CronSource {
                        path,
                        system_style: true,
                        content,
                    }),
                    Err(error) => notes.push(format!(
                        "cron enumeration was not completed for {}: {error}",
                        path.display()
                    )),
                }
            }
        }
        Err(error) => notes.push(format!(
            "cron enumeration was not completed: /etc/cron.d is not readable: {error}"
        )),
    }

    let user_crontabs = PathBuf::from("/var/spool/cron/crontabs");
    match fs::read_dir(&user_crontabs) {
        Ok(entries) => {
            let mut paths = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                match fs::metadata(&path) {
                    Ok(metadata) if metadata.is_file() => paths.push(path),
                    Ok(_) => {}
                    Err(error) => notes.push(format!(
                        "per-user crontab could not be inspected: {}: {error}",
                        path.display()
                    )),
                }
            }
            paths.sort();
            for path in paths.into_iter().take(MAX_CRON_FILES) {
                match fs::read_to_string(&path) {
                    Ok(content) => sources.push(CronSource {
                        path,
                        system_style: false,
                        content,
                    }),
                    Err(error) => notes.push(format!(
                        "per-user crontab enumeration was not completed for {}: {error}",
                        path.display()
                    )),
                }
            }
        }
        Err(error) => notes.push(format!(
            "per-user crontab enumeration was not completed: /var/spool/cron/crontabs is not readable: {error}"
        )),
    }

    if sources.len() > MAX_CRON_FILES {
        notes.push(format!(
            "cron source count reached the {MAX_CRON_FILES}-file cap; remaining cron files were not inspected"
        ));
        sources.truncate(MAX_CRON_FILES);
    }
    (sources, notes)
}

#[cfg(unix)]
fn check_cron(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let (sources, notes) = collect_cron_sources();
    let mut findings = Vec::new();

    for source in sources {
        for (index, line) in source.content.lines().enumerate() {
            let Some(command) = extract_cron_command(line, source.system_style) else {
                continue;
            };
            let candidates = path_candidates(&command);
            let source_evidence = format!(
                "{}:{}: {}",
                source.path.display(),
                index + 1,
                line.trim_end()
            );

            if !command.executable.starts_with('/') {
                continue;
            }
            let executable_path = PathBuf::from(&command.executable);
            if let Ok(metadata) = fs::metadata(&executable_path) {
                if let Some(reason) = writability_reason(
                    metadata.permissions().mode(),
                    metadata.uid(),
                    metadata.gid(),
                    context.euid,
                    context.egid,
                    &context.supplementary_groups,
                ) {
                    findings.push(PrivEscFinding {
                        id: "cron_writable_target".to_string(),
                        title: "A cron command executable is writable by the current principal".to_string(),
                        severity: Severity::High,
                        confidence: "CONFIRMED".to_string(),
                        category: "cron".to_string(),
                        asset: context.host.clone(),
                        evidence: format!(
                            "{source_evidence}; target: {}",
                            file_metadata_evidence(context, &executable_path, &metadata)
                        ),
                        description: format!(
                            "The privileged cron command target is writable ({reason}). Replacing the command content can turn the scheduled job into arbitrary privileged execution."
                        ),
                        remediation: "Restore root ownership and non-writable permissions on the command and every directory through which it can be replaced.".to_string(),
                        mitre: Some("T1053.003".to_string()),
                        cwe: Some("CWE-732".to_string()),
                    });
                }
            }

            let mut world_writable_reported = HashSet::new();
            for candidate in &candidates {
                if world_writable_reported.contains(candidate) {
                    continue;
                }
                let candidate_path = PathBuf::from(candidate);
                let path_evidence = world_writable_path_evidence(context, &candidate_path);
                let Some(path_evidence) = path_evidence else {
                    continue;
                };
                world_writable_reported.insert(candidate.clone());
                findings.push(PrivEscFinding {
                    id: "cron_world_writable_target".to_string(),
                    title: "A cron job references a path in a world-writable directory".to_string(),
                    severity: Severity::High,
                    confidence: "CONFIRMED".to_string(),
                    category: "cron".to_string(),
                    asset: context.host.clone(),
                    evidence: format!("{source_evidence}; referenced path: {path_evidence}"),
                    description: format!(
                        "The cron job references {candidate}, whose path is world-writable or is contained in a world-writable directory. An unprivileged user may be able to influence the content executed by the scheduled job."
                    ),
                    remediation: "Move the script and its data to a root-controlled directory, remove world-writable permissions, and use absolute paths with reviewed ownership.".to_string(),
                    mitre: Some("T1053.003".to_string()),
                    cwe: Some("CWE-732".to_string()),
                });
            }

            if basename_is_dangerous_cron_command(&command.executable) {
                for argument in &command.arguments {
                    for candidate in path_candidates(&CronCommand {
                        executable: argument.clone(),
                        arguments: Vec::new(),
                    }) {
                        let candidate_path = PathBuf::from(&candidate);
                        let Some(path_evidence) =
                            world_writable_path_evidence(context, &candidate_path)
                        else {
                            continue;
                        };
                        findings.push(PrivEscFinding {
                            id: "cron_dangerous_world_writable_arg".to_string(),
                            title: format!(
                                "A privileged cron command {} consumes a world-writable path",
                                Path::new(&command.executable)
                                    .file_name()
                                    .and_then(|name| name.to_str())
                                    .unwrap_or(&command.executable)
                            ),
                            severity: Severity::High,
                            confidence: "CONFIRMED".to_string(),
                            category: "cron".to_string(),
                            asset: context.host.clone(),
                            evidence: format!(
                                "{source_evidence}; dangerous argument path: {path_evidence}"
                            ),
                            description: format!(
                                "The scheduled job invokes {} with an argument under attacker-writable control. Depending on the operation, this can overwrite files, execute staged content, or change permissions.",
                                command.executable
                            ),
                            remediation: "Use root-owned, non-writable source and destination paths, validate paths in the script, and avoid privileged cron jobs that consume attacker-controlled files.".to_string(),
                            mitre: Some("T1053.003".to_string()),
                            cwe: Some("CWE-732".to_string()),
                        });
                    }
                }
            }
        }
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// systemd units and service executables
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn parse_systemd_unit(content: &str) -> (Vec<(usize, String, String)>, Option<String>) {
    let mut exec_starts = Vec::new();
    let mut user = None;
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        match key.trim() {
            "User" => user = Some(value.trim().to_string()),
            "ExecStart" => {
                exec_starts.push((index + 1, value.trim().to_string(), trimmed.to_string()))
            }
            _ => {}
        }
    }
    (exec_starts, user)
}

fn parse_systemd_exec_path(value: &str) -> Option<String> {
    let words = shell_words(value);
    for word in words {
        let candidate = word
            .trim_start_matches(|character: char| matches!(character, '-' | '+' | ':' | '@' | '!'));
        if is_environment_assignment(candidate) {
            continue;
        }
        if candidate.starts_with('/') && !candidate.contains('%') {
            return Some(candidate.to_string());
        }
        break;
    }
    None
}

#[cfg(unix)]
fn collect_systemd_units() -> (Vec<PathBuf>, Vec<String>) {
    let mut units = Vec::new();
    let mut notes = Vec::new();
    for directory in [
        PathBuf::from("/etc/systemd/system"),
        PathBuf::from("/lib/systemd/system"),
    ] {
        match fs::read_dir(&directory) {
            Ok(entries) => {
                let mut paths = Vec::new();
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path
                        .extension()
                        .and_then(|extension| extension.to_str())
                        .map(|extension| extension.eq_ignore_ascii_case("service"))
                        .unwrap_or(false)
                        && fs::metadata(&path)
                            .map(|metadata| metadata.is_file())
                            .unwrap_or(false)
                    {
                        paths.push(path);
                    }
                }
                paths.sort();
                units.extend(paths);
            }
            Err(error) => notes.push(format!(
                "systemd unit enumeration was not completed: {} is not readable: {error}",
                directory.display()
            )),
        }
    }
    units.sort();
    units.dedup();
    if units.len() > MAX_SYSTEMD_UNITS {
        notes.push(format!(
            "systemd unit count reached the {MAX_SYSTEMD_UNITS}-unit cap; remaining units were not inspected"
        ));
        units.truncate(MAX_SYSTEMD_UNITS);
    }
    (units, notes)
}

#[cfg(unix)]
fn check_systemd(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let (units, mut notes) = collect_systemd_units();
    let mut findings = Vec::new();
    let mut checked_unit_directories = HashSet::new();

    for unit in units {
        let content = match fs::read_to_string(&unit) {
            Ok(content) => content,
            Err(error) => {
                notes.push(format!(
                    "systemd unit enumeration was not completed for {}: {error}",
                    unit.display()
                ));
                continue;
            }
        };

        if let Ok(metadata) = fs::metadata(&unit) {
            if let Some(reason) = writability_reason(
                metadata.permissions().mode(),
                metadata.uid(),
                metadata.gid(),
                context.euid,
                context.egid,
                &context.supplementary_groups,
            ) {
                findings.push(PrivEscFinding {
                    id: "systemd_writable_unit".to_string(),
                    title: "A systemd service unit is writable by the current principal".to_string(),
                    severity: Severity::High,
                    confidence: "CONFIRMED".to_string(),
                    category: "writable-service".to_string(),
                    asset: context.host.clone(),
                    evidence: format!(
                        "{}; writable because {reason}",
                        file_metadata_evidence(context, &unit, &metadata)
                    ),
                    description: "A writable systemd unit can be changed so that a root-managed daemon executes attacker-controlled commands after reload or restart.".to_string(),
                    remediation: "Restore root ownership and non-writable permissions on the unit and its containing directory; review the unit through the package/configuration management workflow.".to_string(),
                    mitre: Some("T1543.002".to_string()),
                    cwe: Some("CWE-732".to_string()),
                });
            }
        }

        if let Some(parent) = unit.parent() {
            if checked_unit_directories.insert(parent.to_path_buf()) {
                if let Ok(metadata) = fs::metadata(parent) {
                    if let Some(reason) = writability_reason(
                        metadata.permissions().mode(),
                        metadata.uid(),
                        metadata.gid(),
                        context.euid,
                        context.egid,
                        &context.supplementary_groups,
                    ) {
                        findings.push(PrivEscFinding {
                            id: "systemd_writable_unit".to_string(),
                            title: "A systemd unit directory is writable by the current principal".to_string(),
                            severity: Severity::High,
                            confidence: "CONFIRMED".to_string(),
                            category: "writable-service".to_string(),
                            asset: context.host.clone(),
                            evidence: format!(
                                "{}; writable because {reason}",
                                file_metadata_evidence(context, parent, &metadata)
                            ),
                            description: "An unprivileged user can replace or create a systemd unit in this directory, allowing a root-managed daemon to execute attacker-controlled commands after reload or restart.".to_string(),
                            remediation: "Restore root ownership and non-writable permissions on the systemd unit directory.".to_string(),
                            mitre: Some("T1543.002".to_string()),
                            cwe: Some("CWE-732".to_string()),
                        });
                    }
                }
            }
        }

        let (exec_starts, configured_user) = parse_systemd_unit(&content);
        let service_user = configured_user.unwrap_or_else(|| "root".to_string());
        for (line_number, value, exact_line) in exec_starts {
            let Some(executable) = parse_systemd_exec_path(&value) else {
                continue;
            };
            let executable_path = PathBuf::from(&executable);
            let mut reasons = Vec::new();
            let mut evidence_parts = Vec::new();

            if let Ok(metadata) = fs::metadata(&executable_path) {
                evidence_parts.push(file_metadata_evidence(context, &executable_path, &metadata));
                if let Some(reason) = writability_reason(
                    metadata.permissions().mode(),
                    metadata.uid(),
                    metadata.gid(),
                    context.euid,
                    context.egid,
                    &context.supplementary_groups,
                ) {
                    reasons.push(reason);
                }
            }
            if let Some(parent) = executable_path.parent() {
                if let Ok(metadata) = fs::metadata(parent) {
                    evidence_parts.push(file_metadata_evidence(context, parent, &metadata));
                    if let Some(reason) = writability_reason(
                        metadata.permissions().mode(),
                        metadata.uid(),
                        metadata.gid(),
                        context.euid,
                        context.egid,
                        &context.supplementary_groups,
                    ) {
                        reasons.push(format!("containing directory is writable ({reason})"));
                    }
                }
            }
            if reasons.is_empty() {
                continue;
            }

            findings.push(PrivEscFinding {
                id: "systemd_writable_exec".to_string(),
                title: format!("A systemd ExecStart target is writable (service user: {service_user})"),
                severity: Severity::High,
                confidence: "CONFIRMED".to_string(),
                category: "writable-service".to_string(),
                asset: context.host.clone(),
                evidence: format!(
                    "{}:{}: {}; target/directory metadata: {}; writable because {}",
                    unit.display(),
                    line_number,
                    exact_line,
                    evidence_parts.join("; "),
                    reasons.join("; ")
                ),
                description: format!(
                    "The service executes a program whose path or containing directory is writable by the current principal. The service runs as {service_user}; replacing the executable can produce code execution with that identity."
                ),
                remediation: "Restore root ownership and non-writable permissions on the executable and its parent directories; use a root-controlled service that invokes the reviewed program by absolute path.".to_string(),
                mitre: Some("T1543.002".to_string()),
                cwe: Some("CWE-732".to_string()),
            });
        }
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// PATH and writable privileged configuration files
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_path_directories(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let path_value = match std::env::var("PATH") {
        Ok(value) => value,
        Err(error) => {
            notes.push(format!(
                "writable PATH enumeration was not completed: PATH is not set: {error}"
            ));
            return (findings, notes);
        }
    };

    for entry in std::env::split_paths(&path_value) {
        if entry.as_os_str().is_empty() {
            findings.push(PrivEscFinding {
                id: "relative_path_entry".to_string(),
                title: "PATH contains an empty relative-directory entry".to_string(),
                severity: Severity::Medium,
                confidence: "CONFIRMED".to_string(),
                category: "path".to_string(),
                asset: context.host.clone(),
                evidence: format!("PATH={path_value}; empty entry resolves to the current working directory"),
                description: "An empty PATH component resolves relative executables from the current working directory, allowing command substitution when a privileged process changes into an attacker-controlled directory.".to_string(),
                remediation: "Remove empty PATH entries and use absolute paths for privileged commands.".to_string(),
                mitre: Some("T1574.007".to_string()),
                cwe: Some("CWE-426".to_string()),
            });
            continue;
        }
        match fs::metadata(&entry) {
            Ok(metadata) => {
                if let Some(reason) = writability_reason(
                    metadata.permissions().mode(),
                    metadata.uid(),
                    metadata.gid(),
                    context.euid,
                    context.egid,
                    &context.supplementary_groups,
                ) {
                    findings.push(PrivEscFinding {
                        id: "writable_path_dir".to_string(),
                        title: "A PATH directory is writable by the current principal".to_string(),
                        severity: Severity::Medium,
                        confidence: "CONFIRMED".to_string(),
                        category: "path".to_string(),
                        asset: context.host.clone(),
                        evidence: format!(
                            "PATH={path_value}; entry={} mode={} uid={} gid={}; writable because {reason}",
                            entry.display(),
                            format_mode(metadata.permissions().mode()),
                            metadata.uid(),
                            metadata.gid()
                        ),
                        description: "A writable PATH directory allows a local user to place an executable earlier in the search order. The impact depends on whether a privileged process resolves commands through this PATH without an absolute path.".to_string(),
                        remediation: "Remove untrusted directories from privileged PATH values and ensure privileged jobs invoke commands by absolute path.".to_string(),
                        mitre: Some("T1574.007".to_string()),
                        cwe: Some("CWE-426".to_string()),
                    });
                }
            }
            Err(error) => notes.push(format!(
                "PATH directory could not be inspected: {}: {error}",
                entry.display()
            )),
        }
    }

    (findings, notes)
}

fn path_suggests_privilege(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    [
        "sudo", "cron", "systemd", "pam.d", "ssh", "shadow", "passwd", "sudoers",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

#[cfg(unix)]
fn scan_privileged_configs(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let root = PathBuf::from("/etc");
    let mut entries_seen = 0usize;
    let mut hit_cap = false;
    let mut unreadable = Vec::new();

    fn walk(
        directory: &Path,
        depth: usize,
        context: &UnixContext,
        entries_seen: &mut usize,
        hit_cap: &mut bool,
        unreadable: &mut Vec<PathBuf>,
        findings: &mut Vec<PrivEscFinding>,
    ) {
        if *hit_cap || depth > MAX_ETC_CONFIG_DEPTH {
            return;
        }
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(_) => {
                unreadable.push(directory.to_path_buf());
                return;
            }
        };
        for entry in entries.flatten() {
            if *entries_seen >= MAX_ETC_CONFIG_ENTRIES {
                *hit_cap = true;
                return;
            }
            *entries_seen += 1;
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                walk(
                    &path,
                    depth + 1,
                    context,
                    entries_seen,
                    hit_cap,
                    unreadable,
                    findings,
                );
                if *hit_cap {
                    return;
                }
            } else if file_type.is_file() && path_suggests_privilege(&path) {
                let metadata = match fs::metadata(&path) {
                    Ok(metadata) => metadata,
                    Err(_) => continue,
                };
                if let Some(reason) = writability_reason(
                    metadata.permissions().mode(),
                    metadata.uid(),
                    metadata.gid(),
                    context.euid,
                    context.egid,
                    &context.supplementary_groups,
                ) {
                    findings.push(PrivEscFinding {
                        id: "privileged_config_writable".to_string(),
                        title: "A privileged configuration file is writable by the current principal".to_string(),
                        severity: Severity::High,
                        confidence: "CONFIRMED".to_string(),
                        category: "writable-config".to_string(),
                        asset: context.host.clone(),
                        evidence: format!(
                            "{}; writable because {reason}",
                            file_metadata_evidence(context, &path, &metadata)
                        ),
                        description: "The path is in a privileged configuration location and is writable by the current principal. A privileged service that consumes it may therefore execute attacker-controlled configuration.".to_string(),
                        remediation: "Restore root ownership and non-writable permissions on the configuration file and its containing directory, and validate it through the configuration-management workflow.".to_string(),
                        mitre: Some("T1546".to_string()),
                        cwe: Some("CWE-732".to_string()),
                    });
                }
            }
        }
    }

    walk(
        &root,
        0,
        context,
        &mut entries_seen,
        &mut hit_cap,
        &mut unreadable,
        &mut findings,
    );

    if hit_cap {
        notes.push(format!(
            "privileged /etc scan stopped at the {MAX_ETC_CONFIG_ENTRIES}-entry cap; remaining entries were not inspected"
        ));
    }
    if !unreadable.is_empty() {
        notes.push(format!(
            "{} privileged /etc directories were not readable: {}",
            unreadable.len(),
            unreadable
                .iter()
                .take(10)
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// Docker / container escape surface
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn find_docker_binary() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join("docker"))
        .find(|candidate| candidate.is_file())
}

#[cfg(unix)]
fn check_docker_socket(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let socket_path = PathBuf::from("/var/run/docker.sock");
    let metadata = match fs::metadata(&socket_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                notes.push(format!(
                    "Docker socket inspection was not completed: {}: {error}",
                    socket_path.display()
                ));
            }
            return (findings, notes);
        }
    };

    let mode = metadata.permissions().mode();
    let owner_accessible = metadata.uid() == context.euid && mode & 0o300 != 0;
    let other_accessible = mode & 0o006 != 0;
    let group_accessible = context.is_in_group(metadata.gid()) && mode & 0o060 != 0;
    let docker_binary = find_docker_binary();
    let binary_text = match &docker_binary {
        Some(path) => format!("docker client binary present at {}", path.display()),
        None => "docker client binary was not found on PATH".to_string(),
    };

    if owner_accessible || other_accessible {
        let access = if owner_accessible {
            "the effective user owns the socket and has read/write permission"
        } else {
            "the socket is readable or writable by other"
        };
        findings.push(PrivEscFinding {
            id: "docker_socket".to_string(),
            title: "The Docker control socket is accessible to the current user".to_string(),
            severity: Severity::Critical,
            confidence: "CONFIRMED".to_string(),
            category: "docker".to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "{}; {binary_text}; access: {access}",
                file_metadata_evidence(context, &socket_path, &metadata)
            ),
            description: "Access to the Docker daemon control socket permits creation of a privileged container or mounting of the host filesystem, which is a direct container-to-host escape path.".to_string(),
            remediation: "Restrict Docker socket ownership and mode to the intended administrative group, avoid giving interactive users daemon access, and expose only a mediated rootless or remote API where possible.".to_string(),
            mitre: Some("T1611".to_string()),
            cwe: Some("CWE-732".to_string()),
        });
    } else if group_accessible
        && metadata.uid() == 0
        && mode & 0o660 == 0o660
        && context.directory.group_gids_by_name.get("docker") == Some(&metadata.gid())
    {
        findings.push(PrivEscFinding {
            id: "docker_group".to_string(),
            title: "The current user is in the docker group".to_string(),
            severity: Severity::Medium,
            confidence: "LIKELY".to_string(),
            category: "docker".to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "{}; group gid={} ({}) is in the effective supplementary groups; {binary_text}",
                file_metadata_evidence(context, &socket_path, &metadata),
                metadata.gid(),
                context.group_name(metadata.gid())
            ),
            description: "Membership in the docker group can provide effective control of the Docker daemon, commonly resulting in host-level root access through a privileged container.".to_string(),
            remediation: "Remove unneeded users from the docker group and use a mediated rootless Docker or narrowly scoped service account for daemon access.".to_string(),
            mitre: Some("T1611".to_string()),
            cwe: Some("CWE-732".to_string()),
        });
    }

    (findings, notes)
}

#[cfg(unix)]
fn check_container_runtime(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let cgroup = match fs::read_to_string("/proc/1/cgroup") {
        Ok(content) => content,
        Err(error) => {
            notes.push(format!(
                "container runtime detection was not completed: /proc/1/cgroup is not readable: {error}"
            ));
            return (findings, notes);
        }
    };
    let markers: Vec<&str> = cgroup
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("docker") || lower.contains("kubepods")
        })
        .collect();
    if markers.is_empty() {
        return (findings, notes);
    }

    let dockerenv = Path::new("/.dockerenv").exists();
    findings.push(PrivEscFinding {
        id: "container_runtime".to_string(),
        title: "The local process appears to run inside a container".to_string(),
        severity: Severity::Low,
        confidence: "LIKELY".to_string(),
        category: "container".to_string(),
        asset: context.host.clone(),
        evidence: format!(
            "/proc/1/cgroup markers: {}; /.dockerenv present: {dockerenv}",
            markers.join("; ")
        ),
        description: "Container markers in the host cgroup view indicate that the current namespace may be isolated from the physical host. Container namespace and mount configuration can create a local escape surface if privileged mounts or capabilities are present.".to_string(),
        remediation: "Run the workload with a non-root user, a read-only root filesystem, dropped capabilities, a restricted seccomp profile, and no privileged or sensitive host mounts.".to_string(),
        mitre: Some("T1611".to_string()),
        cwe: None,
    });

    (findings, notes)
}

// ---------------------------------------------------------------------------
// User namespaces and reducing controls
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_user_namespaces(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let clone_value = match fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        Ok(value) => Some(value.trim().to_string()),
        Err(error) => {
            notes.push(format!(
                "user namespace clone setting was not read: /proc/sys/kernel/unprivileged_userns_clone: {error}"
            ));
            None
        }
    };
    let max_value = match fs::read_to_string("/proc/sys/user/max_user_namespaces") {
        Ok(value) => Some(value.trim().to_string()),
        Err(error) => {
            notes.push(format!(
                "maximum user namespace setting was not read: /proc/sys/user/max_user_namespaces: {error}"
            ));
            None
        }
    };

    let clone_enabled = clone_value.as_deref() == Some("1");
    let namespaces_available = max_value
        .as_deref()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|value| value > 0)
        .unwrap_or(false);
    if clone_enabled || namespaces_available {
        findings.push(PrivEscFinding {
            id: "userns".to_string(),
            title: "Unprivileged user namespaces are available".to_string(),
            severity: Severity::Low,
            confidence: "LIKELY".to_string(),
            category: "namespace".to_string(),
            asset: context.host.clone(),
            evidence: format!(
                "/proc/sys/kernel/unprivileged_userns_clone={}; /proc/sys/user/max_user_namespaces={}",
                clone_value.as_deref().unwrap_or("unreadable"),
                max_value.as_deref().unwrap_or("unreadable")
            ),
            description: "User namespaces can alter UID/GID mappings and namespace visibility for an unprivileged process. Exploitability depends on the kernel, mounted filesystems, and other namespace restrictions.".to_string(),
            remediation: "Where operationally unnecessary, disable unprivileged user namespaces or constrain them with a suitable LSM, seccomp profile, and sysctl policy.".to_string(),
            mitre: Some("T1611".to_string()),
            cwe: Some("CWE-269".to_string()),
        });
    }

    (findings, notes)
}

#[cfg(unix)]
fn check_namespace_restrictions(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    if !context.status.contains_key("NoNewPrivs") {
        notes.push(
            "namespace restriction check was not completed: /proc/self/status did not contain NoNewPrivs"
                .to_string(),
        );
    } else if context.status.get("NoNewPrivs").map(|value| value.trim()) == Some("1") {
        findings.push(PrivEscFinding {
            id: "no_new_privs".to_string(),
            title: "NoNewPrivs is enabled (reducing control)".to_string(),
            severity: Severity::Info,
            confidence: "CONFIRMED".to_string(),
            category: "namespace".to_string(),
            asset: context.host.clone(),
            evidence: "/proc/self/status: NoNewPrivs: 1".to_string(),
            description: "NoNewPrivs prevents the current process from acquiring additional privileges through execve setuid/setgid transitions or file capabilities. This is a reducing control rather than an escalation opportunity.".to_string(),
            remediation: "Retain NoNewPrivs for workloads that do not require privilege transitions and extend it to service sandboxes where feasible.".to_string(),
            mitre: None,
            cwe: None,
        });
    }

    if !context.status.contains_key("Seccomp") {
        notes.push(
            "namespace restriction check was not completed: /proc/self/status did not contain Seccomp"
                .to_string(),
        );
    } else if context.status.get("Seccomp").map(|value| value.trim()) == Some("2") {
        findings.push(PrivEscFinding {
            id: "seccomp_filter".to_string(),
            title: "A seccomp filter is active (reducing control)".to_string(),
            severity: Severity::Info,
            confidence: "CONFIRMED".to_string(),
            category: "namespace".to_string(),
            asset: context.host.clone(),
            evidence: "/proc/self/status: Seccomp: 2".to_string(),
            description: "Seccomp mode 2 indicates that the process is running under a seccomp filter. The filter reduces the available system-call surface; its exact restrictions are not exposed through /proc/self/status.".to_string(),
            remediation: "Retain a restrictive, reviewed seccomp profile and apply it to additional services where appropriate.".to_string(),
            mitre: None,
            cwe: None,
        });
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// Sensitive file permissions
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_sensitive_files(context: &UnixContext) -> (Vec<PrivEscFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();

    let shadow = PathBuf::from("/etc/shadow");
    match File::open(&shadow) {
        Ok(_) => {
            if let Ok(metadata) = fs::metadata(&shadow) {
                findings.push(PrivEscFinding {
                    id: "shadow_readable".to_string(),
                    title: "The password shadow database is readable by the current process".to_string(),
                    severity: Severity::Critical,
                    confidence: "CONFIRMED".to_string(),
                    category: "credentials".to_string(),
                    asset: context.host.clone(),
                    evidence: file_metadata_evidence(context, &shadow, &metadata),
                    description: "The current process can open /etc/shadow, which contains password hashes and is normally restricted to root and a narrowly scoped service group.".to_string(),
                    remediation: "Restore root-only or intended-group access to /etc/shadow, rotate exposed hashes if unauthorized access occurred, and audit access logs.".to_string(),
                    mitre: Some("T1552.001".to_string()),
                    cwe: Some("CWE-732".to_string()),
                });
            }
        }
        Err(error) => notes.push(format!(
            "shadow readability check completed with a negative result: /etc/shadow is not readable by the current process: {error}"
        )),
    }

    let home = match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => PathBuf::from(home),
        _ => {
            notes.push(
                "sensitive SSH/history file checks were not completed: HOME is not set".to_string(),
            );
            return (findings, notes);
        }
    };

    for key_name in ["id_rsa", "id_ed25519"] {
        let key_path = home.join(".ssh").join(key_name);
        match fs::metadata(&key_path) {
            Ok(metadata) => {
                if metadata.permissions().mode() & 0o044 != 0 {
                    findings.push(PrivEscFinding {
                        id: "ssh_private_key_exposed".to_string(),
                        title: format!("SSH private key {key_name} is readable by group or other"),
                        severity: Severity::High,
                        confidence: "CONFIRMED".to_string(),
                        category: "credentials".to_string(),
                        asset: context.host.clone(),
                        evidence: file_metadata_evidence(context, &key_path, &metadata),
                        description: "The private key has group or other read permission. Any principal in that access class can copy the key and authenticate as its owner where the key is trusted.".to_string(),
                        remediation: "Set the private key mode to 0600 (or stricter), verify root/owner ownership, and rotate the key if it may have been exposed.".to_string(),
                        mitre: Some("T1552.004".to_string()),
                        cwe: Some("CWE-732".to_string()),
                    });
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => notes.push(format!(
                "SSH private key permission check was not completed for {}: {error}",
                key_path.display()
            )),
        }
    }

    let history = home.join(".bash_history");
    match fs::metadata(&history) {
        Ok(metadata) => {
            if metadata.permissions().mode() & 0o004 != 0 {
                findings.push(PrivEscFinding {
                    id: "bash_history_exposed".to_string(),
                    title: "Bash history is readable by other users".to_string(),
                    severity: Severity::Low,
                    confidence: "CONFIRMED".to_string(),
                    category: "credentials".to_string(),
                    asset: context.host.clone(),
                    evidence: file_metadata_evidence(context, &history, &metadata),
                    description: "The shell history has world-readable permission and may disclose commands, paths, usernames, or tokens entered interactively.".to_string(),
                    remediation: "Set the history file mode to 0600 and periodically review it for secrets before it is exposed or shared.".to_string(),
                    mitre: Some("T1552.003".to_string()),
                    cwe: Some("CWE-732".to_string()),
                });
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => notes.push(format!(
            "bash history permission check was not completed for {}: {error}",
            history.display()
        )),
    }

    (findings, notes)
}

// ---------------------------------------------------------------------------
// Shared filesystem evidence helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn is_writable_by_principal(
    mode: u32,
    owner_uid: u32,
    owner_gid: u32,
    effective_uid: u32,
    effective_gid: u32,
    supplementary_groups: &[u32],
) -> bool {
    writability_reason(
        mode,
        owner_uid,
        owner_gid,
        effective_uid,
        effective_gid,
        supplementary_groups,
    )
    .is_some()
}

#[cfg(unix)]
fn writability_reason(
    mode: u32,
    owner_uid: u32,
    owner_gid: u32,
    effective_uid: u32,
    effective_gid: u32,
    supplementary_groups: &[u32],
) -> Option<String> {
    if mode & 0o002 != 0 {
        return Some("other-write bit is set".to_string());
    }
    if owner_uid == effective_uid && mode & 0o200 != 0 {
        return Some("the effective user owns the file and has owner-write permission".to_string());
    }
    let group_accessible = owner_gid == effective_gid || supplementary_groups.contains(&owner_gid);
    if group_accessible && mode & 0o020 != 0 {
        return Some(
            "the effective user or one of its groups owns the file and has group-write permission"
                .to_string(),
        );
    }
    None
}

#[cfg(unix)]
fn format_mode(mode: u32) -> String {
    let file_type = match mode & 0o170000 {
        0o140000 => 's',
        0o120000 => 'l',
        0o100000 => '-',
        0o060000 => 'b',
        0o040000 => 'd',
        0o020000 => 'c',
        0o010000 => 'p',
        _ => '?',
    };
    let mut output = String::new();
    output.push(file_type);
    output.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    output.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    output.push(match (mode & 0o4000 != 0, mode & 0o100 != 0) {
        (true, true) => 's',
        (true, false) => 'S',
        (false, _) => 'x',
    });
    output.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    output.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    output.push(match (mode & 0o2000 != 0, mode & 0o010 != 0) {
        (true, true) => 's',
        (true, false) => 'S',
        (false, _) => 'x',
    });
    output.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    output.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    output.push(match (mode & 0o1000 != 0, mode & 0o001 != 0) {
        (true, true) => 't',
        (true, false) => 'T',
        (false, _) => 'x',
    });
    output
}

#[cfg(unix)]
fn file_metadata_evidence(context: &UnixContext, path: &Path, metadata: &Metadata) -> String {
    format!(
        "{} mode={} ({:04o}) uid={} ({}) gid={} ({})",
        path.display(),
        format_mode(metadata.permissions().mode()),
        metadata.permissions().mode() & 0o7777,
        metadata.uid(),
        context.user_name(metadata.uid()),
        metadata.gid(),
        context.group_name(metadata.gid())
    )
}

#[cfg(unix)]
fn special_file_evidence(context: &UnixContext, state: &FileState) -> String {
    format!(
        "{} mode={} ({:04o}) uid={} ({}) gid={} ({})",
        state.path.display(),
        format_mode(state.mode),
        state.mode & 0o7777,
        state.uid,
        context.user_name(state.uid),
        state.gid,
        context.group_name(state.gid)
    )
}

#[cfg(unix)]
fn writable_artifact_finding(
    context: &UnixContext,
    id: &str,
    title: &str,
    path: &Path,
    metadata: &Metadata,
    reason: &str,
    category: &str,
    description: &str,
    remediation: &str,
) -> PrivEscFinding {
    PrivEscFinding {
        id: id.to_string(),
        title: title.to_string(),
        severity: Severity::Critical,
        confidence: "CONFIRMED".to_string(),
        category: category.to_string(),
        asset: context.host.clone(),
        evidence: format!(
            "{}; writable because {reason}",
            file_metadata_evidence(context, path, metadata)
        ),
        description: description.to_string(),
        remediation: remediation.to_string(),
        mitre: Some("T1548".to_string()),
        cwe: Some("CWE-732".to_string()),
    }
}

#[cfg(unix)]
fn world_writable_path_evidence(context: &UnixContext, path: &Path) -> Option<String> {
    if let Ok(metadata) = fs::metadata(path) {
        if metadata.permissions().mode() & 0o002 != 0 {
            return Some(format!(
                "{} is world-writable ({})",
                file_metadata_evidence(context, path, &metadata),
                format_mode(metadata.permissions().mode())
            ));
        }
        if let Some(parent) = path.parent() {
            if let Ok(parent_metadata) = fs::metadata(parent) {
                if parent_metadata.permissions().mode() & 0o002 != 0 {
                    return Some(format!(
                        "{} is contained in world-writable directory {} ({})",
                        path.display(),
                        file_metadata_evidence(context, parent, &parent_metadata),
                        format_mode(parent_metadata.permissions().mode())
                    ));
                }
            }
        }
    } else if let Some(parent) = path.parent() {
        if let Ok(parent_metadata) = fs::metadata(parent) {
            if parent_metadata.permissions().mode() & 0o002 != 0 {
                return Some(format!(
                    "{} does not exist, but its containing directory is world-writable: {} ({})",
                    path.display(),
                    file_metadata_evidence(context, parent, &parent_metadata),
                    format_mode(parent_metadata.permissions().mode())
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// /proc and directory parsing helpers
// ---------------------------------------------------------------------------

fn parse_proc_status(text: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        fields.insert(key.trim().to_string(), value.trim().to_string());
    }
    fields
}

fn parse_u32_list(value: &str) -> Vec<u32> {
    value
        .split_whitespace()
        .filter_map(|item| item.parse::<u32>().ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Unit tests for the pure parsing and permission helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_mask_decoder_uses_linux_capability_bits() {
        assert!(decode_capabilities(0).is_empty());
        let mask = (1u64 << CAP_DAC_OVERRIDE) | (1u64 << CAP_SYS_ADMIN);
        let decoded = decode_capabilities(mask);
        assert!(decoded.contains(&"CAP_DAC_OVERRIDE"));
        assert!(decoded.contains(&"CAP_SYS_ADMIN"));
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn sudoers_parser_extracts_principal_and_nopasswd_commands() {
        let rule = parse_sudoers_rule("operator ALL=(ALL:ALL) NOPASSWD: ALL").unwrap();
        assert_eq!(rule.principal, "operator");
        assert_eq!(rule.commands, vec!["ALL"]);

        let rule = parse_sudoers_rule(
            "operator ALL=(ALL) PASSWD: /bin/ls, NOPASSWD: /bin/bash, /usr/bin/less",
        )
        .unwrap();
        assert_eq!(rule.principal, "operator");
        assert_eq!(rule.commands, vec!["/bin/bash", "/usr/bin/less"]);
    }

    #[test]
    fn sudoers_parser_rejects_rules_without_nopasswd() {
        assert!(parse_sudoers_rule("operator ALL=(ALL) ALL").is_none());
        assert!(parse_sudoers_rule("operator ALL=(ALL) PASSWD: ALL").is_none());
        assert!(parse_sudoers_rule("Defaults env_reset").is_none());
    }

    #[test]
    fn program_classifier_detects_shebang_and_embedded_program_name() {
        let shell = classify_program(b"#!/bin/sh\n/bin/sh\nexit 0\n").unwrap();
        assert_eq!(shell.program, "sh");
        assert_eq!(shell.class, ProgramClass::Interpreter);
        assert!(shell.evidence.starts_with("#!/bin/sh"));

        let find = classify_program(b"\x7fELFGNU find 4.9.0 command usage\0").unwrap();
        assert_eq!(find.program, "find");
        assert_eq!(find.class, ProgramClass::ShellEscape);

        assert!(classify_program(b"ordinary data without a target program\0").is_none());
    }

    #[test]
    fn writable_mode_helper_understands_owner_group_and_other() {
        assert!(is_writable_by_principal(0o002, 0, 0, 1000, 1000, &[]));
        assert!(is_writable_by_principal(0o200, 1000, 1000, 1000, 1000, &[]));
        assert!(is_writable_by_principal(0o020, 0, 1000, 1000, 1000, &[]));
        assert!(is_writable_by_principal(
            0o020,
            0,
            2000,
            1000,
            1000,
            &[2000]
        ));
        assert!(!is_writable_by_principal(0o755, 0, 0, 1000, 1000, &[]));
    }

    #[test]
    fn cron_command_extraction_handles_system_and_user_formats() {
        let command = extract_cron_command("*/5 * * * * root /usr/bin/tool --flag", true).unwrap();
        assert_eq!(command.executable, "/usr/bin/tool");
        assert_eq!(command.arguments, vec!["--flag"]);

        let command = extract_cron_command("*/5 * * * * /tmp/task.sh", false).unwrap();
        assert_eq!(command.executable, "/tmp/task.sh");
        assert!(command.arguments.is_empty());

        let command = extract_cron_command("@reboot root /opt/start.sh", true).unwrap();
        assert_eq!(command.executable, "/opt/start.sh");
    }
}
