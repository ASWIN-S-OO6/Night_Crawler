use anyhow::{Context, Result};
use clap::{Parser, ValueHint};
use night_crawler::{
    ai, config, modules::recursive_agent::run_recursive_agent, orchestrator, skills, state, tui,
    types,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn log_verbose(verbose: bool, msg: &str) {
    if verbose {
        eprintln!("\x1b[2m[verbose] {}\x1b[0m", msg);
    }
}

fn read_wordlist(p: Option<&PathBuf>) -> Option<Vec<String>> {
    p.map(|path| {
        std::fs::read_to_string(path)
            .expect("read wordlist")
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

fn sev_color(sev: &types::Severity) -> &'static str {
    match sev {
        types::Severity::Critical => "\x1b[1;31m",
        types::Severity::High => "\x1b[0;31m",
        types::Severity::Medium => "\x1b[0;33m",
        types::Severity::Low => "\x1b[0;36m",
        types::Severity::Info => "\x1b[2m",
    }
}

/// Strip ANSI escape sequences so visible width can be measured correctly.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // consume a CSI/ESC sequence up to its final byte
            for c2 in chars.by_ref() {
                if ('@'..='~').contains(&c2) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Print a bordered panel row, truncating overlong content so the border stays aligned.
fn panel_row(text: &str, color: &str, width: usize) {
    let plain = strip_ansi(text);
    let count = plain.chars().count();
    let (body, pad) = if count > width {
        let mut t: String = plain.chars().take(width.saturating_sub(1)).collect();
        t.push('…');
        let p = width - t.chars().count();
        (t, p)
    } else {
        (plain.clone(), width - count)
    };
    eprintln!(
        "\x1b[1;35m  ║\x1b[0m{color}{body}\x1b[0m\x1b[1;35m{}║\x1b[0m",
        " ".repeat(pad)
    );
}

/// Print a pre-colored panel row. Unlike [`panel_row`] this preserves the
/// ANSI styling inside `text` and only uses the visible width for padding,
/// so severity counts keep their colors.
fn panel_row_ansi(text: &str, width: usize) {
    let visible = strip_ansi(text).chars().count();
    let pad = width.saturating_sub(visible);
    eprintln!(
        "\x1b[1;35m  ║\x1b[0m{text}\x1b[1;35m{}║\x1b[0m",
        " ".repeat(pad)
    );
}

/// Keep the tail (the informative part) of a long path.
fn ellipsis_left(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n <= width {
        s.to_string()
    } else {
        let keep = width.saturating_sub(1);
        let tail: String = s.chars().skip(n - keep).collect();
        format!("…{}", tail)
    }
}

fn print_banner() {
    const W: usize = 62;
    let bar = "═".repeat(W);
    eprintln!();
    eprintln!("\x1b[1;35m  ╔{}╗\x1b[0m", bar);
    let row = |s: &str| {
        let pad = W.saturating_sub(s.chars().count());
        eprintln!("\x1b[1;35m  ║{}{}║\x1b[0m", s, " ".repeat(pad));
    };
    row("   NIGHT CRAWLER");
    row("   Autonomous Adversary Simulation Agent");
    row("   AI: NVIDIA NIM (nemotron)  ·  output: intelligence report");
    eprintln!("\x1b[1;35m  ╚{}╝\x1b[0m", bar);
    eprintln!();
}

#[derive(Parser, Debug)]
#[command(
    name = "night-crawler",
    version,
    about = "Night Crawler — autonomous adversary simulation agent (NightCrawler)",
    long_about = "Night Crawler is a fully autonomous adversary simulation agent: connect your NVIDIA NIM provider, enter a target, and the NightCrawler agent decides the port strategy, selects enumeration modules, chains follow-up tasks from combined results, and writes a Palantir-style intelligence report.\n\nOnly use against systems you are authorized to test."
)]
struct Cli {
    /// Target: IP address or domain name
    #[arg(value_hint = ValueHint::Other)]
    target: Option<String>,

    /// Optional port override (NightCrawler decides when omitted)
    #[arg(short, long)]
    ports: Option<String>,

    /// TCP connect concurrency
    #[arg(short = 'c', long, default_value = "400")]
    concurrency: usize,

    /// NVIDIA NIM API key (or env NVIDIA_API_KEY)
    #[arg(short = 'k', long)]
    api_key: Option<String>,

    /// NVIDIA NIM model, e.g. nvidia/nemotron-3.5-lightning-30b-a3b
    #[arg(short = 'm', long)]
    model: Option<String>,

    /// NVIDIA-compatible base URL (default https://integrate.api.nvidia.com/v1)
    #[arg(long)]
    base_url: Option<String>,

    /// Provider config file (TOML/JSON/env-style) with api_key/model/base_url
    #[arg(long)]
    provider_config: Option<PathBuf>,

    /// Disable the NightCrawler agent (run tools-only)
    #[arg(long)]
    no_ai: bool,

    /// Enable verbose debug logging
    #[arg(long)]
    verbose: bool,

    /// Don't expand an IP target into domain-based phases via PTR/cert pivots
    #[arg(long)]
    no_pivot: bool,

    /// Custom subdomain wordlist file
    #[arg(long)]
    subdomains_list: Option<PathBuf>,

    /// Custom directory wordlist file
    #[arg(long)]
    dirs_list: Option<PathBuf>,

    /// Custom SNMP communities file
    #[arg(long)]
    snmp_communities: Option<PathBuf>,

    /// Reports output directory (default ./reports)
    #[arg(short = 'o', long, default_value = "./reports")]
    output: PathBuf,

    /// Explicit config file path
    #[arg(long)]
    config: Option<PathBuf>,

    /// List NVIDIA models available for the given API key and exit
    #[arg(long)]
    list_models: bool,

    /// Use the recursive adaptive AI agent (OODA loop).
    ///
    /// This is the DEFAULT: the doctrine requires an evidence-driven agent
    /// that chooses the next move from the observed evidence, not a fixed
    /// module chain. The flag is accepted so that scripts written against
    /// the old default keep working — it is now redundant.
    #[arg(long, conflicts_with = "fixed_phases")]
    recursive: bool,

    /// Run the legacy fixed-phase pipeline instead of the AI-driven OODA
    /// agent.
    ///
    /// The fixed pipeline executes a predetermined module list in order
    /// (port scan → service detect → DNS → web → …). It does not adapt to
    /// evidence and it does not choose its own next action. It is provided
    /// for reproducible module-by-module runs and for environments where
    /// no NVIDIA endpoint is reachable.
    #[arg(long)]
    fixed_phases: bool,

    /// Red-team operation module(s) to run against the discovered web
    /// surface. Repeatable. One of: full, sqli, xss, access_control,
    /// enumeration, injection.
    ///
    /// When omitted, the full red-team operation set runs automatically
    /// against any web surface that recon discovers, and confirmed
    /// vulnerabilities are automatically exploited for data extraction.
    #[arg(long = "module", value_name = "MODULE")]
    modules: Vec<String>,

    /// Launch the interactive full-terminal operator console (TUI).
    /// Equivalent to running the binary with no target argument.
    #[arg(long)]
    tui: bool,

    /// Re-render the report set from an archived `findings.json`.
    ///
    /// Loads a completed engagement's machine-readable results and writes a
    /// fresh report folder (HTML + Markdown + CSV + JSON + graph exports)
    /// without contacting the target again. Useful after a renderer
    /// upgrade: the evidence archive is the record, the report is a
    /// projection of it, and the projection can be rebuilt.
    ///
    /// The target argument is not required in this mode.
    #[arg(long = "render-from", value_name = "FINDINGS_JSON")]
    render_from: Option<PathBuf>,

    /// Active Directory bind DN, e.g. `CORP\svc-scan` or
    /// `CN=svc-scan,OU=Service,DC=corp,DC=local`.
    ///
    /// Without it the directory is queried over an anonymous bind, which
    /// on most networks exposes almost nothing. The value is read-only:
    /// it is used for a single `simple_bind` and never written anywhere.
    #[arg(long = "ad-bind-dn", value_name = "DN")]
    ad_bind_dn: Option<String>,

    /// Active Directory bind password.
    ///
    /// Prefer the environment variable `NIGHT_CRAWLER_AD_PASSWORD` over
    /// this flag — a command line is visible in the process table and in
    /// the shell history.
    #[arg(long = "ad-password", value_name = "PASSWORD")]
    ad_password: Option<String>,

    /// Skip TLS certificate verification on the LDAPS bind.
    ///
    /// Internal certificate authorities routinely issue certificates the
    /// system trust store does not contain. Only use this on a network
    /// you are authorised to test.
    #[arg(long = "ad-insecure-tls")]
    ad_insecure_tls: bool,

    /// LDAP port for the Active Directory enumeration.
    ///
    /// Omit it and the phase uses the directory port the scan actually
    /// found open (LDAPS is preferred). Set it when the directory is
    /// published on a non-standard port, or when a perimeter firewall
    /// hides 389 and the directory only answers on its own port.
    #[arg(long = "ad-port", value_name = "PORT")]
    ad_port: Option<u16>,

    /// Task/objective for the agent to execute (task-driven pentesting).
    ///
    /// Example: --task "find a way into the server and retrieve /etc/passwd"
    /// When provided, NightCrawler becomes a task-driven harness: it plans,
    /// reconnoiters, exploits, extracts data, and reports — automatically
    /// selecting and running the right skills for the objective.
    #[arg(long, value_name = "TASK")]
    task: Option<String>,

    /// List available skills.
    #[arg(long)]
    skills_list: bool,

    /// Install a skill from a URL.
    #[arg(long, value_name = "URL")]
    skills_install: Option<String>,
}

/// Resolve the Active Directory bind password.
///
/// The environment variable wins over the flag, because a password on a
/// command line is visible in the process table and in the shell history.
/// The value is never written to the report or to the persistent
/// assessment state.
fn resolve_ad_password(cli: &Cli) -> Option<String> {
    std::env::var("NIGHT_CRAWLER_AD_PASSWORD")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| cli.ad_password.clone())
}

async fn build_cli_ai(cli: &Cli, cfg: &config::Config, verbose: bool) -> Option<ai::NvClient> {
    if cli.no_ai {
        log_verbose(verbose, "AI disabled via --no-ai flag");
        return None;
    }
    // provider-config file > --api-key flag > env > saved provider.toml > config file
    log_verbose(verbose, "Resolving NVIDIA API key and provider config...");
    let setup: Option<config::ProviderSetup> = if let Some(path) = &cli.provider_config {
        log_verbose(
            verbose,
            &format!("Loading provider config from file: {}", path.display()),
        );
        match config::resolve_provider_input(&path.to_string_lossy()) {
            Ok(s) => {
                log_verbose(verbose, "Provider config loaded successfully from file");
                Some(s)
            }
            Err(e) => {
                eprintln!("\x1b[33mprovider config error: {}\x1b[0m", e);
                None
            }
        }
    } else {
        let key = config::resolve_nvidia_key(cli.api_key.as_deref(), cfg);
        if key.is_some() {
            log_verbose(verbose, "Found API key from CLI flag/env");
        }
        key.map(|key| config::ProviderSetup {
            api_key: key,
            base_url: cli
                .base_url
                .clone()
                .or_else(|| cfg.nvidia.base_url.clone())
                .unwrap_or_else(config::default_base_url),
            model: cli.model.clone().or_else(|| cfg.nvidia.model.clone()),
        })
        .or_else(|| {
            log_verbose(
                verbose,
                "Checking saved provider config (~/.config/nightcrawler/provider.toml)...",
            );
            config::load_saved_provider()
        })
    };

    let setup = match setup {
        Some(s) => s,
        None => {
            log_verbose(
                verbose,
                "No provider setup found - continuing without AI agent",
            );
            return None;
        }
    };

    let model = setup.model.clone().unwrap_or_else(config::default_model);
    log_verbose(
        verbose,
        &format!(
            "Creating NVIDIA NIM client: base_url={}, model={}",
            setup.base_url, model
        ),
    );
    let mut client = ai::NvClient::new(&setup.base_url, &setup.api_key, &model);

    // find a model that actually works with this key (preferred first,
    // then auto-selected from the account's list — NVIDIA models only)
    log_verbose(
        verbose,
        "Connecting to NVIDIA NIM and verifying model availability...",
    );
    match client.connect_and_select(setup.model.clone()).await {
        Ok((_, sel)) => {
            log_verbose(
                verbose,
                &format!("Model connected and verified: {}", sel.note),
            );
            eprintln!("\x1b[1;32m  ✔ {}\x1b[0m", sel.note);
            Some(client)
        }
        Err(e) => {
            log_verbose(verbose, &format!("Model connection failed: {}", e));
            eprintln!("\x1b[33m  ⚠ NightCrawler agent unavailable: {}\x1b[0m", e);
            eprintln!("\x1b[2m    continuing without the agent (evidence-based defaults)\x1b[0m");
            None
        }
    }
}

/// Rebuild the report set from an archived engagement.
///
/// The archived `findings.json` is the record; the report is a projection
/// of it. A renderer upgrade can therefore be applied to a finished
/// engagement without touching the target again — which is the only way to
/// check that the new report tells the truth about a real run.
///
/// This mode contacts nothing. It reads one file and writes one folder.
fn render_from_mode(src: &Path, out_root: &Path) -> Result<()> {
    let raw = std::fs::read_to_string(src)
        .with_context(|| format!("reading archived results {}", src.display()))?;
    let results: crate::types::ReconResults = serde_json::from_str(&raw)
        .with_context(|| format!("parsing archived results {}", src.display()))?;

    eprintln!(
        "\x1b[1;36m[render]\x1b[0m {} — {} finding(s), {} decision(s)",
        results.target.input,
        results.vulns.len(),
        results.ai_decisions.len()
    );

    let html_path = night_crawler::report::write_reports(&results, out_root, None)
        .context("writing the report set")?;

    eprintln!(
        "\x1b[1;32m[render]\x1b[0m report written to {}",
        html_path.display()
    );
    Ok(())
}

async fn list_models_mode(cli: &Cli, cfg: &config::Config) -> Result<()> {
    let (key, base) = if let Some(path) = &cli.provider_config {
        let setup = config::resolve_provider_input(&path.to_string_lossy())?;
        (setup.api_key, setup.base_url)
    } else {
        // Resolution order: explicit flag → environment → config file →
        // the provider the operator verified in the TUI and saved to
        // ~/.config/nightcrawler/provider.toml.
        if let Some(key) = config::resolve_nvidia_key(cli.api_key.as_deref(), cfg) {
            let base = cli
                .base_url
                .clone()
                .or_else(|| cfg.nvidia.base_url.clone())
                .unwrap_or_else(config::default_base_url);
            (key, base)
        } else if let Some(saved) = config::load_saved_provider() {
            (saved.api_key, saved.base_url)
        } else {
            return Err(anyhow::anyhow!(
                "no API key: pass --api-key / --provider-config, set NVIDIA_API_KEY, \
                 or configure nightcrawler.toml (or verify a provider in the TUI, which \
                 saves it to ~/.config/nightcrawler/provider.toml)"
            ));
        }
    };
    let client = ai::NvClient::new(&base, &key, "");
    let models = client.list_models().await?;
    println!("\x1b[1mAvailable NVIDIA models ({}):\x1b[0m", models.len());
    for m in models {
        println!("  \x1b[0;36m●\x1b[0m {}", m);
    }
    Ok(())
}

/// Task-driven pentesting harness.
///
/// Takes an objective (task) and a target, then:
/// 1. Reconnoiters the target (open ports, web surface)
/// 2. Matches skills to the task
/// 3. Executes skills to exploit and extract data
/// 4. Generates a report
async fn run_task_mode(
    target: &str,
    task: &str,
    cli: &Cli,
    cfg: &config::Config,
) -> Result<()> {
    let http_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    let manager = skills::SkillManager::default();

    eprintln!();
    eprintln!("\x1b[1;35m  ╔{}╗\x1b[0m", "═".repeat(62));
    eprintln!("\x1b[1;35m  ║\x1b[0m  NIGHT CRAWLER — TASK-DRIVEN HARNESS\x1b[1;35m{}║\x1b[0m", " ".repeat(24));
    eprintln!("\x1b[1;35m  ║\x1b[0m  Target: {}\x1b[1;35m{}║\x1b[0m", target, " ".repeat(52 - target.len()));
    eprintln!("\x1b[1;35m  ║\x1b[0m  Task: {}\x1b[1;35m{}║\x1b[0m", task, " ".repeat(52 - task.len().min(52)));
    eprintln!("\x1b[1;35m  ╚{}╝\x1b[0m", "═".repeat(62));
    eprintln!();

    // Phase 1: Reconnaissance
    eprintln!("\x1b[1;36m[1/3]\x1b[0m Reconnaissance — probing target surface...");
    let mut recon_evidence = Vec::new();
    let mut open_ports = Vec::new();
    let mut web_surface = Vec::new();

    let ports = [80, 443, 8080, 8443, 3000, 5000, 8000, 8888, 9000, 3306, 5432, 6379, 22, 21, 25, 110, 143, 993, 995, 135, 139, 445, 1433, 1521, 27017, 5984, 50000];
    for port in ports {
        let url = format!("http://{}:{}", target, port);
        if let Ok(resp) = http_client.get(&url).timeout(std::time::Duration::from_secs(3)).send().await {
            open_ports.push(port);
            web_surface.push(url.clone());
            recon_evidence.push(format!("Port {} open (HTTP {})", port, resp.status()));
        } else if let Ok(resp) = http_client.get(format!("https://{}:{}", target, port)).timeout(std::time::Duration::from_secs(3)).send().await {
            open_ports.push(port);
            web_surface.push(format!("https://{}:{}", target, port));
            recon_evidence.push(format!("Port {} open (HTTPS {})", port, resp.status()));
        }
    }

    eprintln!("  Found {} open port(s)", open_ports.len());
    for p in &open_ports {
        eprintln!("    └─ port {} open", p);
    }

    // Phase 2: Skill selection
    eprintln!("\x1b[1;36m[2/3]\x1b[0m Skill selection — matching skills to task...");
    let ctx = skills::types::SkillContext {
        target: target.to_string(),
        task: task.to_string(),
        http_client: http_client.clone(),
        budget_remaining: 500,
        findings_so_far: recon_evidence.clone(),
        extracted_data: Vec::new(),
    };
    let matching = manager.find_for_task(task, &ctx);
    eprintln!("  {} skill(s) match this task", matching.len());
    for s in &matching {
        eprintln!("    └─ {} ({:?})", s.id(), s.category());
    }

    // Phase 3: Skill execution
    eprintln!("\x1b[1;36m[3/3]\x1b[0m Skill execution — exploiting and extracting...");
    let mut all_results = Vec::new();
    for skill in &matching {
        let mut params = std::collections::HashMap::new();
        params.insert("target".to_string(), target.to_string());
        let result = skill.execute(&params, &ctx).await;
        all_results.push(result);
        eprintln!("    [{}] {} — {}", 
            if all_results.last().unwrap().success { "✔" } else { "✘" },
            skill.id(),
            all_results.last().unwrap().output
        );
    }

    // Summarize
    eprintln!();
    eprintln!("\x1b[1;32m═══ TASK EXECUTION COMPLETE ═══\x1b[0m");
    let success_count = all_results.iter().filter(|r| r.success).count();
    eprintln!("  Skills executed: {} ({} succeeded)", all_results.len(), success_count);
    eprintln!("  Open ports: {}", open_ports.len());

    // Extract and display data
    for result in &all_results {
        if let Some(data) = &result.data {
            if let Some(content) = data.get("content") {
                eprintln!("\n\x1b[1;33m━ Extracted file content ━\x1b[0m");
                eprintln!("{}", content.as_str().unwrap_or(""));
            }
            if let Some(extracted) = data.get("extracted") {
                if let Some(arr) = extracted.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            eprintln!("\n\x1b[1;33m━ Extracted data ━\x1b[0m");
                            eprintln!("{}", &s[..s.len().min(2000)]);
                        }
                    }
                }
            }
            if let Some(output) = data.get("output") {
                eprintln!("\n\x1b[1;33m━ Command output ━\x1b[0m");
                eprintln!("{}", output.as_str().unwrap_or(""));
            }
        }
    }

    // Save results to report directory
    let results = serde_json::json!({
        "target": target,
        "task": task,
        "open_ports": open_ports,
        "recon_evidence": recon_evidence,
        "skills_executed": all_results.len(),
        "skills_succeeded": success_count,
        "results": all_results.iter().map(|r| {
            serde_json::json!({
                "skill": r.skill_id,
                "success": r.success,
                "output": r.output,
                "evidence": r.evidence,
                "error": r.error,
            })
        }).collect::<Vec<_>>(),
    });

    let report_path = cli.output.join(format!("task_{}.json", target.replace('.', "_").replace(':', "_")));
    std::fs::create_dir_all(&cli.output)?;
    std::fs::write(&report_path, serde_json::to_string_pretty(&results)?)?;
    eprintln!("\n\x1b[1;32m[✔]\x1b[0m Results saved to {}", report_path.display());

    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    // ensure a rustls crypto provider exists process-wide (ring)
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    let mut cfg = config::Config::load(cli.config.as_ref());
    cfg.scan.max_concurrency = cli.concurrency;

    // --list-models mode
    if cli.list_models {
        return list_models_mode(&cli, &cfg).await;
    }

    // --render-from mode: rebuild the deliverable from an archived
    // engagement. No target is contacted; the archive is the record and the
    // report is a projection of it.
    if let Some(src) = cli.render_from.clone() {
        return render_from_mode(&src, &cli.output);
    }

    // --skills-list mode
    if cli.skills_list {
        let manager = skills::SkillManager::default();
        println!("\x1b[1mAvailable skills ({}):\x1b[0m", manager.skill_count());
        for id in manager.list_skills() {
            println!("  \x1b[0;36m●\x1b[0m {}", id);
        }
        let local = manager.list_local_skills();
        if !local.is_empty() {
            println!("\n\x1b[1mLocally installed skills:\x1b[0m");
            for path in local {
                if let Some(name) = path.file_name() {
                    println!("  \x1b[0;33m●\x1b[0m {} (local)", name.to_string_lossy());
                }
            }
        }
        return Ok(());
    }

    // --skills-install mode
    if let Some(url) = &cli.skills_install {
        let manager = skills::SkillManager::default();
        match manager.install_skill(url).await {
            Ok(def) => {
                println!("\x1b[1;32m[✔]\x1b[0m Skill installed: {} (v{})", def.name, def.version);
                println!("  {}", def.description);
            }
            Err(e) => {
                eprintln!("\x1b[0;31m[!]\x1b[0m Failed to install skill: {}", e);
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // --tui mode or no target provided → launch interactive TUI
    if cli.tui
        || cli
            .target
            .as_deref()
            .map(str::trim)
            .is_none_or(|t| t.is_empty())
    {
        let opts = orchestrator::Opts {
            ports_spec: cli.ports.clone(),
            wordlist_subs: read_wordlist(cli.subdomains_list.as_ref()),
            wordlist_dirs: read_wordlist(cli.dirs_list.as_ref()),
            snmp_communities: read_wordlist(cli.snmp_communities.as_ref()),
            enable_ai: !cli.no_ai,
            allow_pivot: !cli.no_pivot,
            output_dir: cli.output.clone(),
            modules: cli.modules.clone(),
            ad_bind_dn: cli.ad_bind_dn.clone(),
            ad_password: resolve_ad_password(&cli),
            ad_insecure_tls: cli.ad_insecure_tls,
            ad_port: cli.ad_port,
        };
        return tui::run_tui(cli.target.clone(), opts, cfg).await;
    }

    // Resolve target (CLI is the only interface)
    let target = match cli.target.as_deref().map(str::trim) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => {
            eprintln!("\x1b[0;31m[!] no target provided\x1b[0m");
            eprintln!("\x1b[2m    usage: night-crawler <ip|domain> [options]\x1b[0m");
            eprintln!("\x1b[2m    run `night-crawler --help` for all options\x1b[0m");
            std::process::exit(2);
        }
    };

    print_banner();
    log_verbose(cli.verbose, &format!("Target: {}", target));

    // ---- task-driven harness mode ------------------------------------------
    //
    // When --task is provided, NightCrawler becomes a task-driven pentesting
    // harness: it takes an objective like "find a way into the server and
    // retrieve /etc/passwd", plans the attack, reconnoiters the target,
    // selects and executes the right skills, extracts data, and reports.
    if let Some(task) = &cli.task {
        return run_task_mode(&target, task, &cli, &cfg).await;
    }

    let nv = build_cli_ai(&cli, &cfg, cli.verbose).await;

    let opts = orchestrator::Opts {
        ports_spec: cli.ports.clone(),
        wordlist_subs: read_wordlist(cli.subdomains_list.as_ref()),
        wordlist_dirs: read_wordlist(cli.dirs_list.as_ref()),
        snmp_communities: read_wordlist(cli.snmp_communities.as_ref()),
        enable_ai: !cli.no_ai,
        allow_pivot: !cli.no_pivot,
        output_dir: cli.output.clone(),
        modules: cli.modules.clone(),
        ad_bind_dn: cli.ad_bind_dn.clone(),
        ad_password: resolve_ad_password(&cli),
        ad_insecure_tls: cli.ad_insecure_tls,
        ad_port: cli.ad_port,
    };

    let shared = state::SharedState::new(target.clone());
    let shared_scan = shared.clone();
    let shared_task = shared.clone();
    // The AI-driven OODA agent is the default. `--fixed-phases` opts back
    // into the legacy ordered module pipeline; `--recursive` is accepted
    // but redundant now (it is already implied by the default).
    let use_recursive = cli.recursive || !cli.fixed_phases;
    let scan_nv = nv;
    let scan_target = target.clone();
    let cfg_clone = config::Config {
        nvidia: cfg.nvidia.clone(),
        dorking: cfg.dorking.clone(),
        scan: cfg.scan.clone(),
    };

    log_verbose(
        cli.verbose,
        &format!(
            "Starting scan (mode: {}, ai: {})",
            if use_recursive {
                "recursive-agent (AI-driven OODA)"
            } else {
                "fixed-phases (deterministic module pipeline)"
            },
            opts.enable_ai
        ),
    );

    let scan_opts = opts;
    let handle = tokio::spawn(async move {
        if use_recursive {
            // Recursive OODA agent — uses the NVIDIA model when connected,
            // otherwise falls back to its deterministic evidence-based planner.
            run_recursive_agent(&scan_target, &scan_opts, &cfg_clone, shared_task, scan_nv).await
        } else {
            orchestrator::run_scan(&scan_target, &scan_opts, &cfg_clone, shared_task, scan_nv).await
        }
    });

    // ---- live phase progress + OODA trace -----------------------------------
    //
    // Two streams are rendered here:
    //
    //  * the module phases each action registers, and
    //  * the agent's own log stream — Observe → Orient → Decide (with the
    //    model's rationale) → Act → outcome.
    //
    // The second stream is what makes an AI-driven engagement legible.
    // Without it the CLI printed only a phase checklist, and a recursive
    // run was indistinguishable from a hard-coded command chain: the
    // operator could not tell whether a model was choosing the next move
    // or whether a fixed list was being executed.
    let mut announced: HashSet<usize> = HashSet::new();
    let mut reported: HashSet<usize> = HashSet::new();
    let mut log_cursor: u64 = 0;
    loop {
        if handle.is_finished() {
            break;
        }
        {
            let s = shared_scan.state.lock().unwrap();
            let total = s.phases.len();
            for (i, p) in s.phases.iter().enumerate() {
                match &p.status {
                    state::PhaseStatus::Running => {
                        if announced.insert(i) {
                            if use_recursive {
                                // In OODA mode the `[n/m]` counter is a lie:
                                // the 26-slot catalogue is not a pipeline and
                                // the agent may insert phases dynamically, so
                                // the indices run out of order.
                                eprintln!("\x1b[1;35m  ▶ {}\x1b[0m", p.name);
                            } else {
                                eprintln!(
                                    "\x1b[1;35m  ▶ [{:>2}/{}] {}\x1b[0m",
                                    i + 1,
                                    total,
                                    p.name
                                );
                            }
                        }
                    }
                    state::PhaseStatus::Done => {
                        if reported.insert(i) {
                            announced.insert(i);
                            if use_recursive {
                                eprintln!(
                                    "  \x1b[1;32m✔ {}\x1b[0m \x1b[2m{}\x1b[0m",
                                    p.name, p.summary
                                );
                            } else {
                                eprintln!(
                                    "  \x1b[1;32m✔ [{:>2}/{}] {}\x1b[0m \x1b[2m{}\x1b[0m",
                                    i + 1,
                                    total,
                                    p.name,
                                    p.summary
                                );
                            }
                        }
                    }
                    state::PhaseStatus::Skipped(r) => {
                        if reported.insert(i) {
                            announced.insert(i);
                            if use_recursive {
                                eprintln!("  \x1b[2m– {} — {}\x1b[0m", p.name, r);
                            } else {
                                eprintln!(
                                    "  \x1b[2m– [{:>2}/{}] {} — {}\x1b[0m",
                                    i + 1,
                                    total,
                                    p.name,
                                    r
                                );
                            }
                        }
                    }
                    state::PhaseStatus::Failed(r) => {
                        if reported.insert(i) {
                            announced.insert(i);
                            if use_recursive {
                                eprintln!("  \x1b[0;31m✖ {} — {}\x1b[0m", p.name, r);
                            } else {
                                eprintln!(
                                    "  \x1b[0;31m✖ [{:>2}/{}] {} — {}\x1b[0m",
                                    i + 1,
                                    total,
                                    p.name,
                                    r
                                );
                            }
                        }
                    }
                    state::PhaseStatus::Pending => {}
                }
            }
        }

        // Drain the agent's reasoning stream. Lines are consumed by
        // sequence number, so each is printed exactly once.
        for line in shared_scan.drain_log_stream(&mut log_cursor) {
            eprintln!("\x1b[2m  │\x1b[0m {}", line);
        }

        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }

    // The scan task may have logged its final lines after the last poll.
    for line in shared_scan.drain_log_stream(&mut log_cursor) {
        eprintln!("\x1b[2m  │\x1b[0m {}", line);
    }

    let scan_result = handle.await.unwrap_or_else(|e| {
        if e.is_panic() {
            Err(anyhow::anyhow!("scan thread panicked: {:?}", e))
        } else if e.is_cancelled() {
            Err(anyhow::anyhow!("scan cancelled"))
        } else {
            Err(anyhow::anyhow!("join error: {}", e))
        }
    });

    // ---- final intelligence briefing ----------------------------------------
    const W: usize = 62;
    let bar = "═".repeat(W);

    // The findings register is the authoritative source for the vulnerability
    // counts: it is the exact set the HTML report's findings table lists.
    //
    // The live feed is a *narrative* of the engagement — it also carries
    // observations (open ports, discovered paths, scanner alerts, the agent's
    // own status). Counting the feed produced a banner that claimed 20
    // findings while the report listed 11: the operator saw two different
    // numbers for the same engagement and had no way to tell which was
    // right. The register wins; the feed's remainder is reported separately
    // as observations.
    let register: Vec<types::VulnFinding> = match &scan_result {
        Ok(r) => r.vulns.clone(),
        Err(_) => Vec::new(),
    };

    // Who actually drove the action sequence? This is not a cosmetic
    // question: an unauthorized NVIDIA endpoint demotes the engagement to
    // the deterministic planner, and a report that does not say so lets
    // the operator believe a model was making decisions when it was not.
    let provenance: types::AgentProvenance = match &scan_result {
        Ok(r) => r.agent_provenance(),
        Err(_) => types::AgentProvenance {
            ai_decisions: 0,
            planner_decisions: 0,
        },
    };

    {
        let s = shared_scan.state.lock().unwrap();
        let elapsed = chrono::Local::now()
            .signed_duration_since(s.started)
            .num_seconds();

        let done_count = s
            .phases
            .iter()
            .filter(|p| matches!(p.status, state::PhaseStatus::Done))
            .count();
        let skip_count = s
            .phases
            .iter()
            .filter(|p| matches!(p.status, state::PhaseStatus::Skipped(_)))
            .count();
        let fail_count = s
            .phases
            .iter()
            .filter(|p| matches!(p.status, state::PhaseStatus::Failed(_)))
            .count();

        let (c_crit, c_high, c_med, c_low, c_info) = {
            let mut c = (0usize, 0usize, 0usize, 0usize, 0usize);
            for v in &register {
                match v.severity {
                    types::Severity::Critical => c.0 += 1,
                    types::Severity::High => c.1 += 1,
                    types::Severity::Medium => c.2 += 1,
                    types::Severity::Low => c.3 += 1,
                    types::Severity::Info => c.4 += 1,
                }
            }
            c
        };

        // Observations are everything in the live feed that is evidence about
        // the attack surface rather than a validated vulnerability.
        let observations = s
            .findings
            .iter()
            .filter(|f| f.kind == state::FindingKind::Signal)
            .count();

        eprintln!();
        eprintln!("\x1b[1;35m  ╔{}╗\x1b[0m", bar);
        panel_row("   MISSION COMPLETE", "\x1b[1;35m", W);
        eprintln!("\x1b[1;35m  ╠{}╣\x1b[0m", "─".repeat(W));
        panel_row(&format!("   Target     {}", s.target_label), "\x1b[0m", W);
        panel_row(&format!("   Duration   {}s", elapsed), "\x1b[0m", W);
        if let Some(note) = &s.ai_note {
            panel_row(&format!("   Agent      {}", note), "\x1b[1;32m", W);
        }
        // The engine row states which execution mode ran, and the driver
        // row states who chose the actions. A planner-only run is flagged
        // in red: the operator must not read it as a model-driven
        // engagement.
        let engine_label = if !use_recursive {
            "fixed-phase module pipeline".to_string()
        } else if provenance.is_ai_driven() {
            "OODA agent (model-driven)".to_string()
        } else if provenance.is_planner_only() {
            "OODA agent (degraded to deterministic planner)".to_string()
        } else if provenance.is_mixed() {
            "OODA agent (partially model-driven)".to_string()
        } else {
            "OODA agent (no decisions recorded)".to_string()
        };
        panel_row(&format!("   Engine     {}", engine_label), "\x1b[0m", W);
        panel_row(
            &format!("   Driver     {}", provenance.summary()),
            if provenance.is_planner_only() {
                "\x1b[1;31m"
            } else if provenance.is_ai_driven() {
                "\x1b[1;32m"
            } else {
                "\x1b[0;33m"
            },
            W,
        );
        if provenance.is_planner_only() {
            panel_row(
                "             the NVIDIA endpoint was unreachable — the model did not drive",
                "\x1b[1;31m",
                W,
            );
        }
        panel_row(
            &format!(
                "   Phases     {} done · {} skipped · {} failed",
                done_count, skip_count, fail_count
            ),
            "\x1b[0m",
            W,
        );
        panel_row_ansi(
            &format!(
                "   Findings   {} total   \x1b[1;31m{} crit\x1b[0m   \x1b[0;31m{} high\x1b[0m   \x1b[0;33m{} med\x1b[0m   \x1b[0;36m{} low\x1b[0m   \x1b[0;37m{} info\x1b[0m",
                register.len(),
                c_crit,
                c_high,
                c_med,
                c_low,
                c_info
            ),
            W,
        );
        panel_row(
            &format!(
                "   Observed   {} signal(s) — attack-surface evidence, not findings",
                observations
            ),
            "\x1b[0;37m",
            W,
        );

        // severity breakdown — colored dots (single bordered row)
        if !register.is_empty() {
            let dots_plain = format!(
                "   ● critical {}   ● high {}   ● medium {}   ● low {}   ● info {}",
                c_crit, c_high, c_med, c_low, c_info
            );
            let dots_colored = format!(
                "   \x1b[1;31m●\x1b[0m \x1b[2mcritical {}\x1b[0m   \x1b[0;31m●\x1b[0m \x1b[2mhigh {}\x1b[0m   \x1b[0;33m●\x1b[0m \x1b[2mmedium {}\x1b[0m   \x1b[0;36m●\x1b[0m \x1b[2mlow {}\x1b[0m   \x1b[0;37m●\x1b[0m \x1b[2minfo {}\x1b[0m",
                c_crit, c_high, c_med, c_low, c_info
            );
            eprintln!(
                "\x1b[1;35m  ║\x1b[0m{}\x1b[1;35m{}║\x1b[0m",
                dots_colored,
                " ".repeat(W.saturating_sub(dots_plain.chars().count()))
            );
        }

        // Top findings — taken from the same register the report lists, so
        // the terminal and the deliverable can never disagree.
        let mut ranked: Vec<&types::VulnFinding> = register.iter().collect();
        ranked.sort_by_key(|f| f.severity.rank());
        let notable: Vec<&types::VulnFinding> = ranked
            .into_iter()
            .filter(|f| {
                matches!(
                    f.severity,
                    types::Severity::Critical | types::Severity::High | types::Severity::Medium
                )
            })
            .take(8)
            .collect();
        if !notable.is_empty() {
            eprintln!("\x1b[1;35m  ╠{}╣\x1b[0m", "─".repeat(W));
            panel_row("   TOP FINDINGS", "\x1b[1;35m", W);
            for f in notable {
                let c = sev_color(&f.severity);
                let prefix = format!("   ● [{}] ", f.severity.label());
                let room = W.saturating_sub(prefix.chars().count() + 1);
                let mut title: String = f.title.chars().take(room).collect();
                if f.title.chars().count() > room {
                    title.push('…');
                }
                let shown = format!("{}{}", prefix, title);
                eprintln!(
                    "\x1b[1;35m  ║\x1b[0m{severity}{shown}\x1b[0m\x1b[1;35m{}║\x1b[0m",
                    " ".repeat(W.saturating_sub(shown.chars().count())),
                    severity = c
                );
            }
        }

        // intelligence products
        if let Some(rp) = &s.report_path {
            eprintln!("\x1b[1;35m  ╠{}╣\x1b[0m", "─".repeat(W));
            panel_row("   INTELLIGENCE PRODUCTS", "\x1b[1;35m", W);
            let p = std::path::Path::new(rp);
            let dir = p.parent().unwrap_or_else(|| std::path::Path::new("."));
            for (label, path) in [
                ("dashboard ", rp.clone()),
                ("markdown  ", dir.join("report.md").display().to_string()),
                (
                    "evidence  ",
                    dir.join("findings.json").display().to_string(),
                ),
                (
                    "findings-csv",
                    dir.join("findings.csv").display().to_string(),
                ),
                (
                    "link-graph",
                    dir.join("link_analysis.mmd").display().to_string(),
                ),
            ] {
                panel_row(
                    &format!(
                        "   {} {}",
                        label,
                        ellipsis_left(&path, W.saturating_sub(15))
                    ),
                    "\x1b[0;36m",
                    W,
                );
            }
        }

        if let Some(err) = &s.error {
            eprintln!("\x1b[1;35m  ╠{}╣\x1b[0m", "─".repeat(W));
            panel_row("   ERROR", "\x1b[0;31m", W);
            panel_row(&format!("   {}", err), "\x1b[0;31m", W);
        }

        eprintln!("\x1b[1;35m  ╚{}╝\x1b[0m", bar);
        eprintln!();
    }

    match scan_result {
        Ok(_results) => {
            eprintln!("\x1b[2m  graphical intelligence dashboard written · open report.html to explore\x1b[0m\n");
            Ok(())
        }
        Err(e) => {
            eprintln!("  \x1b[0;31mscan error: {}\x1b[0m\n", e);
            // A failed engagement must be distinguishable from a clean run in
            // CI/CD pipelines and shell scripting.
            std::process::exit(1);
        }
    }
}
