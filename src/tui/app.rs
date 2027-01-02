//! Night Crawler — Interactive Terminal Console (TUI)
//!
//! Pure-CLI, full-terminal operator console. No browser, no HTTP server,
//! no GUI toolkit — just ratatui + crossterm drawing into the operator's
//! terminal.
//!
//! Flow:
//! ```text
//!   ┌──────────────┐   ┌───────────────┐   ┌─────────────┐
//!   │ API key entry │──▶│ Model picker  │──▶│ Target entry│
//!   └──────────────┘   └───────────────┘   └─────────────┘
//!                                                     │
//!                        ┌────────────────────────────▼──────────┐
//!                        │ Scan mode + red-team module selection│
//!                        └────────────────────────────┬──────────┘
//!                                                     │
//!                        ┌────────────────────────────▼──────────┐
//!                        │ Live scan (OODA / fixed pipeline)      │
//!                        └────────────────────────────┬──────────┘
//!                                                     │
//!                        ┌────────────────────────────▼──────────┐
//!                        │ Results browser (findings, paths, …)   │
//!                        └───────────────────────────────────────┘
//! ```
//!
//! The live scan view polls the real [`crate::state::SharedState`] — the
//! exact same state the orchestrator and the recursive OODA agent write to
//! — so what the operator sees is the real scan, not a simulation.

use crate::ai::NvClient;
use crate::config::{self, Config};
use crate::orchestrator::Opts;
use crate::state::{PhaseStatus, SharedState};
use crate::types::{ReconResults, Severity};
use anyhow::Result;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Borders, Cell, Clear, Gauge, List, ListItem, ListState, Paragraph, Row, Table,
        TableState, Tabs, Wrap,
    },
    Frame, Terminal,
};
use std::collections::HashMap;
use std::io::{self, Stdout};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// UI screens in the setup → scan → results flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// Enter / manage NVIDIA API key
    ApiKeyEntry,
    /// Pick a verified model from the NVIDIA catalog
    ModelSelect,
    /// Enter target (IP or domain)
    TargetEntry,
    /// Choose scan engine (recursive/fixed) and red-team modules
    ModeSelect,
    /// Enter a task/objective for task-driven pentesting
    TaskEntry,
    /// Skill marketplace for downloading/installing skills
    SkillMarketplace,
    /// Live scan view polling `SharedState`
    Scanning,
    /// Post-scan results browser with tabs
    Results,
}

/// Scan engine selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Recursive,
    Fixed,
}

/// The screen that follows a successful model selection.
///
/// A model selection is a local decision and must never be gated on a
/// network round-trip, so the transition is a pure function of the
/// operator's input rather than of a provider's health.
fn screen_after_model_selection(target: &str) -> Screen {
    if target.trim().is_empty() {
        Screen::TargetEntry
    } else {
        Screen::ModeSelect
    }
}

/// Tabs in the results viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultsTab {
    Summary,
    Findings,
    /// The prosecutor / defender / judge exchange over each candidate.
    Adjudication,
    /// The specialist sub-agents the planner spawned.
    SubAgents,
    AttackPaths,
    ExploitationRecs,
    Evidence,
    RawJson,
    /// Skills executed during task-driven scan
    Skills,
}

/// Background events from the scan task to the UI.
#[derive(Debug)]
pub enum UiEvent {
    /// `NvClient::list_models()` returned.
    ModelsLoaded(Vec<String>),
    /// `list_models()` failed.
    ModelsFailed(String),
    /// `NvClient::ping()` succeeded; we know the model works.
    ModelVerified { model: String, note: String },
    /// `ping()` failed.
    VerifyFailed(String),
    /// Scan task finished.
    ScanFinished(Result<ReconResults, String>),
    /// Provider was saved (success or error).
    ProviderSaved(Result<(), String>),
}

/// The full TUI application state machine.
pub struct App {
    /// Current screen.
    screen: Screen,
    /// Shared state polled for live progress during scanning.
    shared: Arc<SharedState>,
    /// Config loaded from disk/env.
    cfg: Config,
    /// CLI-provided options (ports, wordlists, etc.) that the TUI may override.
    cli_opts: Opts,
    /// NVIDIA client once we have a verified key+model.
    nv: Option<Arc<Mutex<Option<NvClient>>>>,
    /// Raw API key currently configured (saved provider or freshly entered).
    api_key: Option<String>,
    /// Base URL used for the NVIDIA endpoint.
    base_url: String,
    /// Handle of the running scan task (so it can be aborted).
    scan_handle: Option<JoinHandle<()>>,
    /// Model list from the NVIDIA API.
    model_list: Vec<String>,
    /// Index of the selected model in the list.
    model_idx: usize,
    /// Filter text for the model list.
    model_filter: String,
    /// Target the user entered.
    target: String,
    /// Whether the target looks like a domain vs IP.
    target_is_domain: bool,
    /// Selected scan mode.
    scan_mode: ScanMode,
    /// Red-team modules selected (Suite::parse strings).
    selected_modules: Vec<String>,
    /// Current cursor for multi-select.
    ///
    /// The cursor indexes the **filtered** module list, not the full
    /// catalogue. Keeping the two in step is what makes the `/` filter
    /// real: typing `sql` narrows the list and the cursor moves inside
    /// the narrowed list, so Space always toggles the row the operator
    /// is looking at.
    module_cursor: usize,
    /// Filter text for the red-team module list.
    ///
    /// Deliberately separate from `model_filter`: the two filters live
    /// on different screens and sharing one buffer meant the module
    /// filter typed into the model screen's field, where it did nothing.
    module_filter: String,
    /// Task/objective for task-driven pentesting (e.g. "find a way into the server and retrieve /etc/passwd")
    task_objective: String,
    /// Whether we're in task-driven mode
    task_mode: bool,
    /// Skill manager for task-driven mode
    skill_manager: Option<crate::skills::SkillManager>,
    /// Whether we've already started a scan this session.
    scan_started: bool,
    /// Result of the completed scan.
    scan_result: Option<Result<ReconResults, String>>,
    /// Tab selected in results view.
    results_tab: ResultsTab,
    /// Table state for findings table.
    findings_table_state: TableState,
    /// Scroll offset for evidence/raw JSON panes.
    evidence_scroll: usize,
    /// Event channel for background tasks.
    event_tx: mpsc::UnboundedSender<UiEvent>,
    event_rx: mpsc::UnboundedReceiver<UiEvent>,
    /// Status bar message.
    status_msg: Option<String>,
    /// Absolute path of the graphical HTML report for the current results.
    ///
    /// The scan writes `report.html` itself; the TUI has to *know where it
    /// landed* or the operator is left with a graphical deliverable they
    /// cannot find. The path is shown on the Summary tab and refreshed by
    /// the export action.
    report_path: Option<String>,
    /// Error message to display.
    error_msg: Option<String>,
    /// Advisory warning to display.
    ///
    /// Kept separate from `error_msg` because an advisory background check
    /// (the model verification ping) must be *visible* without pretending
    /// to be a hard error — and without pretending to be a clean result
    /// either (doctrine §15: an absent finding is never a clean surface).
    warn_msg: Option<String>,
    /// Input buffer for text entry prompts.
    input_buffer: String,
    /// Input mode: what the input buffer is for.
    input_mode: InputMode,
    /// Cursor position inside input_buffer.
    input_cursor: usize,
    /// Show/hide API key characters.
    show_key: bool,
    /// Last UI tick for rate-limiting redraws.
    last_tick: Instant,
    /// Whether we're in the quit confirmation dialog.
    quit_confirm: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMode {
    None,
    ApiKey,
    ModelFilter,
    Target,
    ModuleFilter,
    Task,
}

impl App {
    /// Create a new app with the shared state and CLI options.
    pub fn new(shared: Arc<SharedState>, cli_opts: Opts, cfg: Config) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let base_url = cfg
            .nvidia
            .base_url
            .clone()
            .unwrap_or_else(config::default_base_url);

        // Seed the red-team selection from the CLI so an operator who
        // launched with `--module sqli` does not silently lose that
        // choice when the TUI takes over. The ids are canonicalised to
        // the catalogue's own names so the selection list always matches
        // the rows the operator sees.
        let initial_modules: Vec<String> = {
            let mut out: Vec<String> = Vec::new();
            for m in &cli_opts.modules {
                if let Some(suite) = crate::modules::redteam::Suite::parse(m) {
                    let id = suite.name().to_string();
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
            out
        };

        App {
            screen: Screen::ApiKeyEntry,
            shared,
            cfg: cfg.clone(),
            cli_opts,
            nv: None,
            api_key: None,
            base_url,
            scan_handle: None,
            model_list: Vec::new(),
            model_idx: 0,
            model_filter: String::new(),
            target: String::new(),
            target_is_domain: true,
            scan_mode: ScanMode::Recursive,
            selected_modules: initial_modules,
            module_cursor: 0,
            module_filter: String::new(),
            task_objective: String::new(),
            task_mode: false,
            skill_manager: None,
            scan_started: false,
            scan_result: None,
            results_tab: ResultsTab::Summary,
            findings_table_state: TableState::default(),
            evidence_scroll: 0,
            event_tx: tx,
            event_rx: rx,
            status_msg: None,
            report_path: None,
            error_msg: None,
            warn_msg: None,
            input_buffer: String::new(),
            input_mode: InputMode::None,
            input_cursor: 0,
            show_key: false,
            last_tick: Instant::now(),
            quit_confirm: false,
        }
    }

    /// Resolve the one-line footer message and its colour.
    ///
    /// Priority is **error → warning → status**. Errors used to be hidden
    /// behind a stale status message (both lived in the same slot and
    /// `status_msg` won), which meant a rejected API key could be shown
    /// as an informational line. Warnings sit between: an advisory failure
    /// is neither an error nor a clean result.
    fn status_line<'a>(&'a self, fallback: &'a str) -> (&'a str, Color) {
        if let Some(e) = self.error_msg.as_deref() {
            (e, Color::Red)
        } else if let Some(w) = self.warn_msg.as_deref() {
            (w, Color::Yellow)
        } else if let Some(s) = self.status_msg.as_deref() {
            (s, Color::Cyan)
        } else {
            (fallback, Color::Cyan)
        }
    }

    /// Main run loop.
    pub async fn run(&mut self, terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
        // Try to load a saved provider on startup.
        if let Some(saved) = config::load_saved_provider() {
            self.api_key = Some(saved.api_key.clone());
            self.base_url = saved.base_url.clone();
            let client = NvClient::new(
                &saved.base_url,
                &saved.api_key,
                saved.model.as_deref().unwrap_or(""),
            );
            self.nv = Some(Arc::new(Mutex::new(Some(client))));
            self.status_msg = Some(format!(
                "Loaded saved provider (key: {})",
                key_preview(&saved.api_key)
            ));
            // Fetch the model list in the background and show the picker.
            self.load_models_async();
            self.screen = Screen::ModelSelect;
        }

        // If we have a target from CLI args, remember it — the target entry
        // screen is still shown so the operator can confirm/change it.
        if !self.target.trim().is_empty() {
            self.status_msg = Some(format!(
                "{} — target pre-loaded from CLI",
                self.status_msg.clone().unwrap_or_default()
            ));
        }

        loop {
            // Handle background events (model list, scan result, etc.)
            while let Ok(event) = self.event_rx.try_recv() {
                self.handle_ui_event(event).await;
            }

            // Redraw at ~15 FPS when scanning, otherwise on event.
            let needs_redraw = matches!(self.screen, Screen::Scanning)
                || self.last_tick.elapsed() > Duration::from_millis(66);
            if needs_redraw || event::poll(Duration::from_millis(16))? {
                terminal.draw(|f| self.ui(f))?;
                self.last_tick = Instant::now();
            }

            // Handle keyboard/mouse.
            if event::poll(Duration::from_millis(0))? {
                if let Event::Key(key) = event::read()? {
                    if self.handle_key(key).await? {
                        break;
                    }
                }
            }

            // Quit confirmation timeout.
            if self.quit_confirm && self.last_tick.elapsed() > Duration::from_secs(3) {
                self.quit_confirm = false;
            }
        }

        Ok(())
    }

    /// Handle background events.
    async fn handle_ui_event(&mut self, event: UiEvent) {
        match event {
            UiEvent::ModelsLoaded(list) => {
                self.model_list = list;
                // Prefer the configured default model when it is present.
                let default_model = config::default_model();
                self.model_idx = self
                    .model_list
                    .iter()
                    .position(|m| m == &default_model)
                    .or_else(|| {
                        self.model_list
                            .iter()
                            .position(|m| m.to_ascii_lowercase().contains("nemotron"))
                    })
                    .unwrap_or(0);
                self.status_msg = Some(format!("Loaded {} NVIDIA models", self.model_list.len()));

                // The key is proven usable (the API answered /models) — persist it.
                self.persist_provider(None);

                // If we were waiting on the key, continue to model selection.
                if self.screen == Screen::ApiKeyEntry {
                    self.screen = Screen::ModelSelect;
                }
            }
            UiEvent::ModelsFailed(e) => {
                self.error_msg = Some(format!("Failed to load models: {}", e));
            }
            UiEvent::ModelVerified { model, note } => {
                // Save the verified model as our selected one.
                if let Some(nv_arc) = &self.nv {
                    if let Ok(mut guard) = nv_arc.lock() {
                        if let Some(nv) = guard.as_mut() {
                            nv.model = model.clone();
                        }
                    }
                }
                // Persist the verified key + model for the next launch.
                self.persist_provider(Some(model.clone()));
                self.warn_msg = None;
                self.status_msg = Some(format!("Model verified: {}", note));
                // NOTE: no screen transition here. The operator advanced the
                // moment they selected the model; this event only reports
                // the outcome of the advisory background check. Advancing
                // again would yank them off the screen they are on.
            }
            UiEvent::VerifyFailed(e) => {
                // Advisory only — this must not block or move the operator.
                // It is surfaced as a warning, not an error: the selection
                // itself succeeded, and the scan may still work (the
                // recursive agent falls back to its deterministic planner
                // after repeated AI failures).
                self.warn_msg = Some(format!("Model verification failed: {}", e));
            }
            UiEvent::ScanFinished(res) => {
                self.scan_result = Some(res);
                self.screen = Screen::Results;
                self.results_tab = ResultsTab::Summary;
                self.findings_table_state = TableState::default();
                self.evidence_scroll = 0;
                // The scan writes the graphical report itself; pick up where
                // it landed so the operator can find and share it without
                // pressing export first.
                self.report_path = self.shared.with(|s| s.report_path.clone());
            }
            UiEvent::ProviderSaved(res) => match res {
                Ok(()) => self.status_msg = Some("Provider saved".into()),
                Err(e) => self.error_msg = Some(format!("Save failed: {}", e)),
            },
        }
    }

    /// Global key handler — dispatches per-screen.
    async fn handle_key(&mut self, key: KeyEvent) -> Result<bool> {
        // Global quit.
        if key.code == KeyCode::Char('q') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(true);
        }
        if key.code == KeyCode::Esc && !matches!(self.screen, Screen::Scanning) {
            if self.quit_confirm {
                return Ok(true); // second Esc = quit
            }
            self.quit_confirm = true;
            return Ok(false);
        }
        self.quit_confirm = false;

        // Per-screen dispatch.
        match self.screen {
            Screen::ApiKeyEntry => self.handle_api_key_key(key).await?,
            Screen::ModelSelect => self.handle_model_select_key(key).await?,
            Screen::TargetEntry => self.handle_target_entry_key(key).await?,
            Screen::ModeSelect => self.handle_mode_select_key(key).await?,
            Screen::TaskEntry => self.handle_task_entry_key(key).await?,
            Screen::SkillMarketplace => self.handle_skill_marketplace_key(key).await?,
            Screen::Scanning => self.handle_scanning_key(key).await?,
            Screen::Results => self.handle_results_key(key).await?,
        }
        Ok(false)
    }

    // ──────────────────────────────────────────────────────────────────────
    // API KEY ENTRY
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_api_key_key(&mut self, key: KeyEvent) -> Result<()> {
        if self.input_mode == InputMode::ApiKey {
            match key.code {
                KeyCode::Enter => {
                    let key = self.input_buffer.trim().to_string();
                    if key.is_empty() {
                        self.error_msg = Some("API key cannot be empty".into());
                        return Ok(());
                    }
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                    self.input_mode = InputMode::None;
                    self.verify_and_load_models(key).await;
                }
                KeyCode::Char(c) => {
                    self.input_buffer.insert(self.input_cursor, c);
                    self.input_cursor += 1;
                }
                KeyCode::Backspace => {
                    if self.input_cursor > 0 {
                        self.input_cursor -= 1;
                        self.input_buffer.remove(self.input_cursor);
                    }
                }
                KeyCode::Left => {
                    if self.input_cursor > 0 {
                        self.input_cursor -= 1;
                    }
                }
                KeyCode::Right => {
                    if self.input_cursor < self.input_buffer.len() {
                        self.input_cursor += 1;
                    }
                }
                KeyCode::Esc => {
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                    self.input_mode = InputMode::None;
                }
                _ => {}
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Char('v') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.show_key = !self.show_key;
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                // Clear saved provider.
                if let Some(path) = config::saved_provider_path().to_str() {
                    let _ = std::fs::remove_file(path);
                }
                self.nv = None;
                self.api_key = None;
                self.model_list.clear();
                self.status_msg = Some("Cleared saved provider".into());
            }
            KeyCode::Char('d') => {
                // Delete saved config file.
                if let Some(path) = config::saved_provider_path().to_str() {
                    let _ = std::fs::remove_file(path);
                }
                self.nv = None;
                self.api_key = None;
                self.model_list.clear();
                self.status_msg = Some("Deleted saved config".into());
            }
            KeyCode::Char('e') | KeyCode::Char('E') => {
                // Re-enter the API key (saved provider keys expire).
                self.input_mode = InputMode::ApiKey;
                self.input_buffer.clear();
                self.input_cursor = 0;
                self.status_msg = Some("Enter a fresh NVIDIA API key".into());
            }
            KeyCode::Enter => {
                if self.api_key.is_some() {
                    // A provider is already configured — verify it and continue.
                    self.load_models_async();
                    self.screen = Screen::ModelSelect;
                } else {
                    self.input_mode = InputMode::ApiKey;
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Persist the currently configured provider (key + optional model).
    fn persist_provider(&mut self, model: Option<String>) {
        let Some(key) = self.api_key.clone() else {
            return;
        };
        let setup = config::ProviderSetup {
            api_key: key,
            base_url: self.base_url.clone(),
            model: model.or_else(|| {
                self.model_list
                    .get(self.model_idx)
                    .cloned()
                    .or_else(|| Some(config::default_model()))
            }),
        };
        match config::save_provider(&setup) {
            Ok(()) => self.status_msg = Some("Provider saved to ~/.config/nightcrawler".into()),
            Err(e) => self.error_msg = Some(format!("Save failed: {}", e)),
        }
    }

    /// Spawn a background fetch of the NVIDIA model list.
    fn load_models_async(&mut self) {
        let Some(nv_arc) = self.nv.clone() else {
            self.error_msg = Some("No NVIDIA client configured".into());
            return;
        };
        let tx = self.event_tx.clone();
        tokio::spawn(async move {
            let client = { nv_arc.lock().ok().and_then(|g| g.clone()) };
            let res = match client {
                Some(c) => c.list_models().await,
                None => Err(anyhow::anyhow!("no NVIDIA client configured")),
            };
            match res {
                Ok(models) => {
                    let _ = tx.send(UiEvent::ModelsLoaded(models));
                }
                Err(e) => {
                    let _ = tx.send(UiEvent::ModelsFailed(e.to_string()));
                }
            }
        });
    }

    /// Verify the entered API key by fetching the model list, then pick a default.
    async fn verify_and_load_models(&mut self, api_key: String) {
        let base_url = self.base_url.clone();
        let client = NvClient::new(&base_url, &api_key, "");
        self.api_key = Some(api_key);
        self.nv = Some(Arc::new(Mutex::new(Some(client))));
        self.status_msg = Some("Verifying NVIDIA API key…".into());
        self.error_msg = None;
        self.load_models_async();
    }

    fn render_api_key_entry(&self, f: &mut Frame, area: Rect) {
        let title = " NIGHT CRAWLER · NVIDIA NIM AUTHENTICATION ";
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(3),
                Constraint::Length(1),
                Constraint::Length(3),
                Constraint::Length(1),
                Constraint::Min(0),
            ])
            .split(inner);

        // Key input line.
        let key_display = if self.show_key {
            self.input_buffer.clone()
        } else if self.input_mode == InputMode::ApiKey {
            "•".repeat(self.input_buffer.len())
        } else if let Some(nv_arc) = &self.nv {
            match nv_arc.lock().ok().and_then(|g| g.clone()) {
                Some(nv) => nv.key_preview(),
                None => "[no key]".into(),
            }
        } else {
            "[no key loaded]".into()
        };

        let key_style = if self.input_mode == InputMode::ApiKey {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::Green)
        };
        f.render_widget(
            Paragraph::new(key_display).style(key_style).block(
                Block::default()
                    .title(" API KEY ")
                    .borders(Borders::ALL)
                    .border_style(
                        Style::default().fg(if self.input_mode == InputMode::ApiKey {
                            Color::Yellow
                        } else {
                            Color::DarkGray
                        }),
                    ),
            ),
            chunks[1],
        );

        // Status.
        let (status, status_color) = self.status_line(if self.api_key.is_some() {
            "Saved provider loaded — Enter to list models, E to re-enter the key, Ctrl+U to clear"
        } else {
            "No provider — press Enter to enter your NVIDIA API key"
        });
        f.render_widget(
            Paragraph::new(status)
                .style(Style::default().fg(status_color))
                .wrap(Wrap { trim: true }),
            chunks[3],
        );

        // Help.
        let help = "Enter continue/edit · E re-enter key · Ctrl+V toggle visibility · Ctrl+U clear saved · D delete · Esc quit";
        f.render_widget(
            Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
            chunks[5],
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // MODEL SELECTION
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_model_select_key(&mut self, key: KeyEvent) -> Result<()> {
        if self.input_mode == InputMode::ModelFilter {
            match key.code {
                KeyCode::Enter => {
                    self.input_mode = InputMode::None;
                }
                KeyCode::Char(c) => {
                    self.model_filter.push(c);
                    self.apply_model_filter();
                }
                KeyCode::Backspace => {
                    self.model_filter.pop();
                    self.apply_model_filter();
                }
                KeyCode::Esc => {
                    self.model_filter.clear();
                    self.apply_model_filter();
                    self.input_mode = InputMode::None;
                }
                _ => {}
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Char('/') => {
                self.input_mode = InputMode::ModelFilter;
                self.model_filter.clear();
                self.apply_model_filter();
            }
            KeyCode::Up => {
                if self.model_idx > 0 {
                    self.model_idx -= 1;
                }
            }
            KeyCode::Down => {
                if self.model_idx + 1 < self.model_list.len() {
                    self.model_idx += 1;
                }
            }
            KeyCode::Enter => {
                if self.model_list.is_empty() {
                    self.error_msg = Some("No models loaded".into());
                    return Ok(());
                }
                self.select_model_and_advance().await;
            }
            KeyCode::Char('r') => {
                // Refresh model list.
                self.load_models_async();
            }
            KeyCode::Char('e') | KeyCode::Char('E') => {
                // Go back to the API key screen to enter a fresh key.
                self.screen = Screen::ApiKeyEntry;
                self.error_msg = None;
                self.status_msg = Some("Enter a fresh NVIDIA API key (E)".into());
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_model_filter(&mut self) {
        if self.model_filter.is_empty() {
            return;
        }
        let f = self.model_filter.to_ascii_lowercase();
        if let Some(idx) = self
            .model_list
            .iter()
            .position(|m| m.to_ascii_lowercase().contains(&f))
        {
            self.model_idx = idx;
        }
    }

    /// **Enter selects the model and moves straight on to the next section.**
    ///
    /// Verification is *advisory, not a gate*. The old flow made the
    /// transition conditional on a live chat ping: `Enter` spawned the
    /// ping, and only a successful ping advanced the screen. A provider
    /// that is unreachable, throttled, unauthorised, or simply slow turned
    /// model selection into a dead end — the operator pressed Enter, the
    /// screen did not move, and there was no way past it except `Esc` and
    /// a fresh key. Selection is a local decision; it must never depend on
    /// a network round-trip.
    ///
    /// The model is applied and persisted immediately, the operator
    /// advances, and the verification runs detached in the background. A
    /// failed verification is reported as a **warning** on whichever
    /// screen the operator is on by then — it never traps them here, and
    /// it never silently reads as "verified".
    async fn select_model_and_advance(&mut self) {
        let model = self.model_list[self.model_idx].clone();

        // Clear any stale message *before* persisting: `persist_provider`
        // reports a save failure through `error_msg`, and clearing it
        // afterwards would swallow that failure.
        self.error_msg = None;
        self.warn_msg = None;

        // Apply the selection to the live client.
        if let Some(nv_arc) = &self.nv {
            if let Ok(mut guard) = nv_arc.lock() {
                if let Some(nv) = guard.as_mut() {
                    nv.model = model.clone();
                }
            }
        }

        // Persist key + model for the next launch. This sets `status_msg`
        // on success, so the selection message is written *after* it.
        self.persist_provider(Some(model.clone()));

        self.status_msg = Some(format!(
            "Model selected: {} — verifying in background…",
            model
        ));

        // Advance immediately — never wait on the network to move on.
        self.screen = screen_after_model_selection(&self.target);

        // Advisory verification, detached.
        self.verify_model_in_background(model);
    }

    /// Spawn a background ping of the chosen model.
    ///
    /// The result arrives as [`UiEvent::ModelVerified`] or
    /// [`UiEvent::VerifyFailed`] and is surfaced on whatever screen the
    /// operator has reached by then. It never changes the screen.
    fn verify_model_in_background(&mut self, model: String) {
        let Some(nv_arc) = self.nv.clone() else {
            self.warn_msg =
                Some("No NVIDIA client available — the scan will run without the agent.".into());
            return;
        };
        let tx = self.event_tx.clone();
        tokio::spawn(async move {
            let client = { nv_arc.lock().ok().and_then(|g| g.clone()) };
            let res = match client {
                Some(c) => Some(
                    tokio::time::timeout(Duration::from_secs(90), c.ping(&model))
                        .await
                        .map_err(|_| anyhow::anyhow!("model ping timed out after 90s"))
                        .and_then(|r| r),
                ),
                None => None,
            };
            match res {
                Some(Ok(())) => {
                    let _ = tx.send(UiEvent::ModelVerified {
                        model,
                        note: "chat verified".into(),
                    });
                }
                Some(Err(e)) => {
                    let _ = tx.send(UiEvent::VerifyFailed(e.to_string()));
                }
                None => {
                    let _ = tx.send(UiEvent::VerifyFailed("no NVIDIA client available".into()));
                }
            }
        });
    }

    fn render_model_selection(&self, f: &mut Frame, area: Rect) {
        let title = " MODEL SELECTION · NVIDIA ONLY ";
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(0),
                Constraint::Length(3),
            ])
            .split(inner);

        // Filter bar.
        let filter_text = if self.input_mode == InputMode::ModelFilter {
            format!("Filter: {}_", self.model_filter)
        } else if !self.model_filter.is_empty() {
            format!("Filter: {} (Esc to clear)", self.model_filter)
        } else {
            "Filter: (press / to filter)".into()
        };
        f.render_widget(
            Paragraph::new(filter_text)
                .style(
                    Style::default().fg(if self.input_mode == InputMode::ModelFilter {
                        Color::Yellow
                    } else {
                        Color::Cyan
                    }),
                )
                .block(
                    Block::default()
                        .title(" FILTER ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(
                            if self.input_mode == InputMode::ModelFilter {
                                Color::Yellow
                            } else {
                                Color::DarkGray
                            },
                        )),
                ),
            chunks[0],
        );

        // Model list.
        let items: Vec<ListItem> = self
            .model_list
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let selected = i == self.model_idx;
                let style = if selected {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                let prefix = if selected { "▶ " } else { "  " };
                ListItem::new(Line::from(vec![
                    Span::styled(prefix, style),
                    Span::styled(m, style),
                ]))
            })
            .collect();

        let list = List::new(items)
            .block(
                Block::default()
                    .title(format!(" MODELS ({}) ", self.model_list.len()))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan));

        let mut state = ListState::default();
        state.select(Some(self.model_idx));
        f.render_stateful_widget(list, chunks[1], &mut state);

        // Status / help.
        let (status, status_color) = self.status_line("Select a model and press Enter to continue");
        let help = "↑/Down select · / filter · Enter select & continue · R refresh · E re-enter key · Esc back";
        let status_chunk = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(chunks[2]);
        f.render_widget(
            Paragraph::new(status)
                .style(Style::default().fg(status_color))
                .wrap(Wrap { trim: true }),
            status_chunk[0],
        );
        f.render_widget(
            Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
            status_chunk[1],
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // TARGET ENTRY
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_target_entry_key(&mut self, key: KeyEvent) -> Result<()> {
        if self.input_mode == InputMode::Target {
            match key.code {
                KeyCode::Enter => {
                    let t = self.input_buffer.trim().to_string();
                    if t.is_empty() {
                        self.error_msg = Some("Target cannot be empty".into());
                        return Ok(());
                    }
                    self.target = t;
                    self.target_is_domain = !self.target.contains(':')
                        && (self.target.contains('.')
                            || self.target.parse::<std::net::IpAddr>().is_err());
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                    self.input_mode = InputMode::None;
                    self.screen = Screen::ModeSelect;
                }
                KeyCode::Char(c) => {
                    self.input_buffer.insert(self.input_cursor, c);
                    self.input_cursor += 1;
                }
                KeyCode::Backspace => {
                    if self.input_cursor > 0 {
                        self.input_cursor -= 1;
                        self.input_buffer.remove(self.input_cursor);
                    }
                }
                KeyCode::Left => {
                    if self.input_cursor > 0 {
                        self.input_cursor -= 1;
                    }
                }
                KeyCode::Right => {
                    if self.input_cursor < self.input_buffer.len() {
                        self.input_cursor += 1;
                    }
                }
                KeyCode::Esc => {
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                    self.input_mode = InputMode::None;
                }
                _ => {}
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Enter => {
                self.input_mode = InputMode::Target;
                self.input_buffer = self.target.clone();
                self.input_cursor = self.input_buffer.len();
            }
            KeyCode::Char('t') | KeyCode::Char('T') => {
                // Enter task-driven mode directly from Target Entry
                self.screen = Screen::TaskEntry;
            }
            _ => {}
        }
        Ok(())
    }

    fn render_target_entry(&self, f: &mut Frame, area: Rect) {
        let title = " TARGET ENTRY ";
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Min(0),
            ])
            .split(inner);

        // Target input.
        let display = if self.input_mode == InputMode::Target {
            format!("{}_", self.input_buffer)
        } else if !self.target.is_empty() {
            format!("{} (press Enter to change)", self.target)
        } else {
            "Enter target (IP or domain)".into()
        };
        let style = if self.input_mode == InputMode::Target {
            Style::default().fg(Color::Yellow)
        } else if !self.target.is_empty() {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        f.render_widget(
            Paragraph::new(display).style(style).block(
                Block::default()
                    .title(" TARGET ")
                    .borders(Borders::ALL)
                    .border_style(
                        Style::default().fg(if self.input_mode == InputMode::Target {
                            Color::Yellow
                        } else {
                            Color::DarkGray
                        }),
                    ),
            ),
            chunks[0],
        );

        // Detected kind.
        let kind: &str = if self.target.is_empty() {
            "unknown"
        } else if self.target_is_domain {
            "domain"
        } else {
            "IP address"
        };
        f.render_widget(
            Paragraph::new(format!("Detected kind: {}", kind))
                .style(Style::default().fg(Color::Cyan))
                .block(
                    Block::default()
                        .title(" TYPE ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::DarkGray)),
                ),
            chunks[1],
        );

        // Help / status.
        let (status, status_color) = self.status_line("Enter target and press Enter to continue");
        let help = "Enter edit · Esc back";
        let status_chunk = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(chunks[2]);
        f.render_widget(
            Paragraph::new(status)
                .style(Style::default().fg(status_color))
                .wrap(Wrap { trim: true }),
            status_chunk[0],
        );
        f.render_widget(
            Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
            status_chunk[1],
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // TASK ENTRY (objective-driven pentesting)
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_task_entry_key(&mut self, key: KeyEvent) -> Result<()> {
        if self.input_mode == InputMode::Task {
            match key.code {
                KeyCode::Enter => {
                    let obj = self.input_buffer.trim().to_string();
                    if obj.is_empty() {
                        self.error_msg = Some("Task objective cannot be empty".into());
                        return Ok(());
                    }
                    self.task_objective = obj;
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                    self.input_mode = InputMode::None;
                    // Initialize skill manager and start task-driven scan
                    self.start_task_scan().await?;
                }
                KeyCode::Char(c) => {
                    self.input_buffer.insert(self.input_cursor, c);
                    self.input_cursor += 1;
                }
                KeyCode::Backspace => {
                    if self.input_cursor > 0 {
                        self.input_cursor -= 1;
                        self.input_buffer.remove(self.input_cursor);
                    }
                }
                KeyCode::Left => {
                    if self.input_cursor > 0 {
                        self.input_cursor -= 1;
                    }
                }
                KeyCode::Right => {
                    if self.input_cursor < self.input_buffer.len() {
                        self.input_cursor += 1;
                    }
                }
                KeyCode::Esc => {
                    self.input_buffer.clear();
                    self.input_cursor = 0;
                    self.input_mode = InputMode::None;
                }
                _ => {}
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Enter => {
                self.input_mode = InputMode::Task;
                self.input_buffer = self.task_objective.clone();
                self.input_cursor = self.input_buffer.len();
            }
            KeyCode::Char('s') | KeyCode::Char('S') => {
                // Open skill marketplace
                if self.skill_manager.is_none() {
                    self.skill_manager = Some(crate::skills::SkillManager::default());
                }
                self.screen = Screen::SkillMarketplace;
            }
            _ => {}
        }
        Ok(())
    }

    fn render_task_entry(&self, f: &mut Frame, area: Rect) {
        let title = " TASK-DRIVEN PENTESTING — OBJECTIVE ";
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(1),
                Constraint::Min(0),
            ])
            .split(inner);

        // Task input.
        let display = if self.input_mode == InputMode::Task {
            format!("{}_", self.input_buffer)
        } else if !self.task_objective.is_empty() {
            format!("{} (press Enter to edit, S for skill marketplace)", self.task_objective)
        } else {
            "Enter your objective (e.g. \"find a way into the server and retrieve /etc/passwd\")".into()
        };
        let style = if self.input_mode == InputMode::Task {
            Style::default().fg(Color::Yellow)
        } else if !self.task_objective.is_empty() {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        f.render_widget(
            Paragraph::new(display).style(style).block(
                Block::default()
                    .title(" OBJECTIVE ")
                    .borders(Borders::ALL)
                    .border_style(
                        Style::default().fg(if self.input_mode == InputMode::Task {
                            Color::Yellow
                        } else {
                            Color::DarkGray
                        }),
                    ),
            ),
            chunks[0],
        );

        // Target display.
        let target_display = if !self.target.is_empty() {
            format!("Target: {}", self.target)
        } else {
            "No target set (go back to Target Entry)".into()
        };
        f.render_widget(
            Paragraph::new(target_display).style(Style::default().fg(Color::Cyan)).block(
                Block::default()
                    .title(" TARGET ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            ),
            chunks[1],
        );

        // Help / status.
        let (status, status_color) = self.status_line(
            "Enter objective and press Enter to start task-driven scan · S skill marketplace · Esc back"
        );
        let help = "Enter edit · S skill marketplace · Esc back to Mode Select";
        let status_chunk = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(chunks[2]);
        f.render_widget(
            Paragraph::new(status).style(Style::default().fg(status_color)).wrap(Wrap { trim: true }),
            status_chunk[0],
        );
        f.render_widget(
            Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
            status_chunk[1],
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // SKILL MARKETPLACE
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_skill_marketplace_key(&mut self, key: KeyEvent) -> Result<()> {
        let Some(manager) = &self.skill_manager else {
            return Ok(());
        };

        match key.code {
            KeyCode::Up => {
                // Navigate skill list (would need cursor state)
            }
            KeyCode::Down => {
            }
            KeyCode::Enter => {
                // Install selected skill from URL (would need input)
            }
            KeyCode::Char('i') | KeyCode::Char('I') => {
                // Install skill from URL
                self.input_mode = InputMode::Task; // reuse for URL input
                self.input_buffer.clear();
                self.input_cursor = 0;
            }
            KeyCode::Esc => {
                self.screen = Screen::TaskEntry;
            }
            _ => {}
        }
        Ok(())
    }

    fn render_skill_marketplace(&self, f: &mut Frame, area: Rect) {
        let title = " SKILL MARKETPLACE ";
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let Some(manager) = &self.skill_manager else {
            f.render_widget(
                Paragraph::new("No skill manager loaded").style(Style::default().fg(Color::Red)),
                inner,
            );
            return;
        };

        let skills = manager.list_skills();
        let mut lines = Vec::new();
        lines.push(Line::from("Available built-in skills:".to_string()));
        lines.push(Line::from("".to_string()));
        for (i, skill_id) in skills.iter().enumerate() {
            let marker = if i == 0 { "► " } else { "  " };
            lines.push(Line::from(format!("{} {}", marker, skill_id)));
        }
        lines.push(Line::from("".to_string()));
        lines.push(Line::from("Local skills (installed from URL):".to_string()));
        lines.push(Line::from("".to_string()));
        let local = manager.list_local_skills();
        if local.is_empty() {
            lines.push(Line::from("  (none)".to_string()));
        } else {
            for path in local {
                if let Some(name) = path.file_name() {
                    lines.push(Line::from(format!("  {}", name.to_string_lossy())));
                }
            }
        }
        lines.push(Line::from("".to_string()));
        lines.push(Line::from(
            "Press I to install skill from URL · Esc back".to_string(),
        ).style(Style::default().fg(Color::DarkGray)));

        let list = List::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" SKILLS "));
        f.render_widget(list, inner);
    }

    // ──────────────────────────────────────────────────────────────────────
    // MODE SELECT (scan engine + red-team modules)
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_mode_select_key(&mut self, key: KeyEvent) -> Result<()> {
        if self.input_mode == InputMode::ModuleFilter {
            match key.code {
                KeyCode::Enter => {
                    self.input_mode = InputMode::None;
                }
                KeyCode::Char(c) => {
                    self.module_filter.push(c);
                    // The cursor indexes the filtered list, so a narrowing
                    // filter has to pull it back into range.
                    self.module_cursor = 0;
                }
                KeyCode::Backspace => {
                    self.module_filter.pop();
                    self.module_cursor = 0;
                }
                KeyCode::Esc => {
                    // Esc clears the filter and leaves filter mode — the
                    // same two-step the model screen uses.
                    self.module_filter.clear();
                    self.module_cursor = 0;
                    self.input_mode = InputMode::None;
                }
                _ => {}
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Char('1') => {
                self.scan_mode = ScanMode::Recursive;
            }
            KeyCode::Char('2') => {
                self.scan_mode = ScanMode::Fixed;
            }
            KeyCode::Up => {
                if self.module_cursor > 0 {
                    self.module_cursor -= 1;
                }
            }
            KeyCode::Down => {
                let max = self.filtered_modules().len().saturating_sub(1);
                if self.module_cursor < max {
                    self.module_cursor += 1;
                }
            }
            KeyCode::Char(' ') => {
                // Toggle the module under the cursor — which is a row of
                // the *filtered* list, so Space always acts on the row
                // the operator is looking at.
                let Some(module) = self.cursor_module() else {
                    return Ok(());
                };
                let name = module.id;
                if self.selected_modules.iter().any(|s| s == name) {
                    self.selected_modules.retain(|s| s != name);
                } else {
                    self.selected_modules.push(name.into());
                }
                self.normalise_selection();
            }
            KeyCode::Char('a') | KeyCode::Char('A') => {
                // Select every module currently visible. With no filter
                // that is the whole catalogue; with a filter it is the
                // rows the operator narrowed to — which is what they
                // are looking at.
                for module in self.filtered_modules() {
                    if !self.selected_modules.iter().any(|s| s == module.id) {
                        self.selected_modules.push(module.id.into());
                    }
                }
                self.normalise_selection();
            }
            KeyCode::Char('n') | KeyCode::Char('N') => {
                // Select none.
                self.selected_modules.clear();
            }
            KeyCode::Enter => {
                self.start_scan().await?;
            }
            KeyCode::Char('/') => {
                self.input_mode = InputMode::ModuleFilter;
                self.module_filter.clear();
                self.module_cursor = 0;
            }
            KeyCode::Char('t') | KeyCode::Char('T') => {
                // Enter task-driven mode
                if self.target.trim().is_empty() {
                    self.error_msg = Some("Set a target first (go back to Target Entry)".into());
                } else {
                    self.screen = Screen::TaskEntry;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The red-team modules currently visible under the module filter.
    ///
    /// The filter matches the module id, the display name and the
    /// description, case-insensitively, so the operator can type
    /// `sqli`, `sql`, `access` or `idor` and land on the right subset.
    fn filtered_modules(&self) -> Vec<&'static RedTeamModule> {
        let needle = self.module_filter.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return REDTEAM_MODULES.iter().collect();
        }
        REDTEAM_MODULES
            .iter()
            .filter(|m| {
                m.id.to_ascii_lowercase().contains(&needle)
                    || m.name.to_ascii_lowercase().contains(&needle)
                    || m.desc.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// The module under the cursor, if the filtered list has one.
    fn cursor_module(&self) -> Option<&'static RedTeamModule> {
        self.filtered_modules().get(self.module_cursor).copied()
    }

    /// Keep the selection de-duplicated and in catalogue order.
    ///
    /// The order matters for two reasons: the summary line the operator
    /// reads stays stable between keystrokes, and the module list that
    /// reaches the engine is deterministic rather than dependent on the
    /// order the operator happened to press Space in.
    fn normalise_selection(&mut self) {
        let mut out: Vec<String> = Vec::new();
        for module in REDTEAM_MODULES {
            let id = module.id;
            if self.selected_modules.iter().any(|s| s == id) && !out.iter().any(|s| s == id) {
                out.push(id.into());
            }
        }
        self.selected_modules = out;
    }

    fn render_mode_select(&self, f: &mut Frame, area: Rect) {
        let title = " SCAN MODE & RED-TEAM MODULES ";
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(inner);

        // Left: scan mode + the selection summary.
        let left_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(7),
                Constraint::Length(4),
                Constraint::Min(0),
            ])
            .split(chunks[0]);

        let mode_items: Vec<ListItem> = vec![
            (
                "1",
                "Recursive (OODA)",
                "AI-driven adaptive agent — plans each step from evidence",
                self.scan_mode == ScanMode::Recursive,
            ),
            (
                "2",
                "Fixed phases",
                "Deterministic phase pipeline — no AI decisions",
                self.scan_mode == ScanMode::Fixed,
            ),
        ]
        .into_iter()
        .map(|(k, name, desc, sel)| {
            let style = if sel {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("{}  {}  ", k, name), style),
                Span::styled(desc, style.fg(Color::DarkGray)),
            ]))
        })
        .collect();

        let mode_list = List::new(mode_items).block(
            Block::default()
                .title(" SCAN ENGINE ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(mode_list, left_chunks[0]);

        // The selection summary. The operator has to be able to see, at
        // a glance, exactly what the engine is going to probe — a
        // multi-select with no read-back is how the wrong thing gets
        // run.
        let summary = if self.selected_modules.is_empty() {
            (
                "No operations selected".to_string(),
                "Press Space on an operation, or A to select every visible one",
                Color::Yellow,
            )
        } else {
            let names: Vec<String> = self
                .selected_modules
                .iter()
                .map(|id| {
                    REDTEAM_MODULES
                        .iter()
                        .find(|m| m.id == id)
                        .map(|m| m.name.to_string())
                        .unwrap_or_else(|| id.clone())
                })
                .collect();
            (
                format!("{} selected: {}", names.len(), names.join(", ")),
                "Every selected operation is an existence proof — no payload is delivered",
                Color::Green,
            )
        };
        let summary_lines = vec![
            Line::from(Span::styled(
                summary.0,
                Style::default().fg(summary.2).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                summary.1,
                Style::default().fg(Color::DarkGray),
            )),
        ];
        f.render_widget(
            Paragraph::new(summary_lines)
                .wrap(Wrap { trim: true })
                .block(
                    Block::default()
                        .title(" SELECTED RED-TEAM OPERATIONS ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::DarkGray)),
                ),
            left_chunks[1],
        );

        // Right: red-team modules.
        let right_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(6),
                Constraint::Length(11),
                Constraint::Length(3),
            ])
            .split(chunks[1]);

        // Filter bar.
        let filter_text = if self.input_mode == InputMode::ModuleFilter {
            format!("Filter: {}_", self.module_filter)
        } else if !self.module_filter.is_empty() {
            format!("Filter: {} (Esc to clear)", self.module_filter)
        } else {
            "Filter: (press / to filter)".into()
        };
        f.render_widget(
            Paragraph::new(filter_text)
                .style(
                    Style::default().fg(if self.input_mode == InputMode::ModuleFilter {
                        Color::Yellow
                    } else {
                        Color::Cyan
                    }),
                )
                .block(
                    Block::default()
                        .title(" MODULE FILTER ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::DarkGray)),
                ),
            right_chunks[0],
        );

        // Module list — the *filtered* list, with the cursor indexing
        // into it.
        let visible = self.filtered_modules();
        let mod_items: Vec<ListItem> = visible
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let selected = self.selected_modules.iter().any(|s| s == m.id);
                let cursor = i == self.module_cursor;
                let style = if cursor {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else if selected {
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                let check = if selected { "☑" } else { "☐" };
                let cursor_prefix = if cursor { "▶ " } else { "  " };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{} {}  ", cursor_prefix, check), style),
                    Span::styled(m.name, style),
                    Span::styled(format!(" — {}", m.desc), style.fg(Color::DarkGray)),
                ]))
            })
            .collect();

        let mod_title = if self.module_filter.is_empty() {
            format!(" RED-TEAM OPERATIONS ({}) ", self.selected_modules.len())
        } else {
            format!(
                " RED-TEAM OPERATIONS — {} shown, {} selected ",
                visible.len(),
                self.selected_modules.len()
            )
        };
        let mod_list = List::new(mod_items).block(
            Block::default()
                .title(mod_title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(mod_list, right_chunks[1]);

        // Detail pane — what the highlighted operation actually sends and
        // what its evidence proves. The operator chooses between
        // operations; they need to know what each one *is*, not only its
        // name.
        let detail = match self.cursor_module() {
            Some(m) => vec![
                Line::from(Span::styled(
                    m.name.to_string(),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    m.desc.to_string(),
                    Style::default().fg(Color::White),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "PROBES (what is sent)",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    m.probes.to_string(),
                    Style::default().fg(Color::Gray),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "PROVES (what the evidence establishes)",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    m.proves.to_string(),
                    Style::default().fg(Color::Gray),
                )),
            ],
            None => vec![Line::from(Span::styled(
                "No operation matches the current filter — clear it with Esc.",
                Style::default().fg(Color::DarkGray),
            ))],
        };
        f.render_widget(
            Paragraph::new(detail).wrap(Wrap { trim: true }).block(
                Block::default()
                    .title(" OPERATION DETAIL ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            ),
            right_chunks[2],
        );

        // Status / help.
        let (status, status_color) = self.status_line(
            "Select the red-team operations to run (Space toggle, A all visible, N none), then Enter to start",
        );
        let help = "1/2 engine · ↑/Down cursor · Space toggle · A all visible · N none · / filter · Enter start · Esc back";
        let status_chunk = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(right_chunks[3]);
        f.render_widget(
            Paragraph::new(status)
                .style(Style::default().fg(status_color))
                .wrap(Wrap { trim: true }),
            status_chunk[0],
        );
        f.render_widget(
            Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
            status_chunk[1],
        );
    }

    // ──────────────────────────────────────────────────────────────────────
    // START SCAN
    // ──────────────────────────────────────────────────────────────────────

    async fn start_scan(&mut self) -> Result<()> {
        if self.target.trim().is_empty() {
            self.error_msg = Some("No target set".into());
            return Ok(());
        }
        if self.scan_started {
            self.error_msg = Some("Scan already started".into());
            return Ok(());
        }

        // The selection is the operator's explicit statement of what to
        // probe. An empty selection used to be silently rewritten to
        // "full", which meant the TUI ran a suite the operator never
        // chose and reported it as if they had. The engine now refuses
        // and says exactly what to do.
        if self.selected_modules.is_empty() {
            self.status_msg = Some(
                "No red-team operations selected — press Space on an operation (or A for all) before starting"
                    .into(),
            );
            return Ok(());
        }

        // Build Opts from CLI + TUI selections.
        let mut opts = self.cli_opts.clone();
        opts.modules = self.selected_modules.clone();

        self.scan_started = true;
        self.screen = Screen::Scanning;

        // Prepare shared state.
        let shared = self.shared.clone();
        shared.scan_started(&self.target);

        // Prepare NVIDIA client (already verified or None).
        let nv = self.nv.clone().and_then(|arc| {
            let guard = arc.lock().ok()?;
            guard.clone()
        });

        let cfg = self.cfg.clone();
        let target = self.target.clone();
        let tx = self.event_tx.clone();
        let use_recursive = self.scan_mode == ScanMode::Recursive;

        // Spawn the scan task.
        let handle = tokio::spawn(async move {
            let res = if use_recursive {
                crate::modules::recursive_agent::run_recursive_agent(
                    &target, &opts, &cfg, shared, nv,
                )
                .await
            } else {
                crate::orchestrator::run_scan(&target, &opts, &cfg, shared, nv).await
            };
            let event = match res {
                Ok(r) => UiEvent::ScanFinished(Ok(r)),
                Err(e) => UiEvent::ScanFinished(Err(e.to_string())),
            };
            let _ = tx.send(event);
        });
        self.scan_handle = Some(handle);

        Ok(())
    }

    // ──────────────────────────────────────────────────────────────────────
    // TASK-DRIVEN SCAN (skill-based exploitation)
    // ──────────────────────────────────────────────────────────────────────

    async fn start_task_scan(&mut self) -> Result<()> {
        if self.target.trim().is_empty() {
            self.error_msg = Some("No target set".into());
            return Ok(());
        }
        if self.task_objective.trim().is_empty() {
            self.error_msg = Some("No task objective set".into());
            return Ok(());
        }
        if self.scan_started {
            self.error_msg = Some("Scan already started".into());
            return Ok(());
        }

        // Initialize skill manager if not already done
        if self.skill_manager.is_none() {
            self.skill_manager = Some(crate::skills::SkillManager::default());
        }

        self.task_mode = true;
        self.scan_started = true;
        self.screen = Screen::Scanning;

        // Prepare shared state.
        let shared = self.shared.clone();
        shared.scan_started(&self.target);

        // Build Opts from CLI + TUI selections (same as start_scan).
        let mut opts = self.cli_opts.clone();
        opts.modules = self.selected_modules.clone();

        // Prepare NVIDIA client (already verified or None).
        let nv = self.nv.clone().and_then(|arc| {
            let guard = arc.lock().ok()?;
            guard.clone()
        });

        let cfg = self.cfg.clone();
        let target = self.target.clone();
        let task = self.task_objective.clone();
        let tx = self.event_tx.clone();
        let use_recursive = self.scan_mode == ScanMode::Recursive;

        // Spawn the task-driven scan task.
        let handle = tokio::spawn(async move {
            let res = if use_recursive {
                // Run recursive agent with task-driven skill execution
                crate::modules::recursive_agent::run_recursive_agent_with_task(
                    &target, &task, &opts, &cfg, shared, nv,
                )
                .await
            } else {
                crate::orchestrator::run_scan_with_task(&target, &task, &opts, &cfg, shared, nv).await
            };
            let event = match res {
                Ok(r) => UiEvent::ScanFinished(Ok(r)),
                Err(e) => UiEvent::ScanFinished(Err(e.to_string())),
            };
            let _ = tx.send(event);
        });
        self.scan_handle = Some(handle);

        Ok(())
    }

    // ──────────────────────────────────────────────────────────────────────
    // SCANNING (live progress)
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_scanning_key(&mut self, key: KeyEvent) -> Result<()> {
        match key.code {
            // Abort the engagement and return to setup.
            KeyCode::Char('q') | KeyCode::Esc => {
                if let Some(h) = self.scan_handle.take() {
                    h.abort();
                }
                self.scan_started = false;
                self.error_msg = Some("Scan aborted by operator".into());
                self.screen = Screen::ModeSelect;
            }
            _ => {}
        }
        Ok(())
    }

    fn render_scanning(&self, f: &mut Frame, area: Rect) {
        let s = self.shared.state.lock().unwrap();

        let title = format!(" SCANNING · {} ", self.target);
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        // Layout: left = phases, right = reasoning/findings/logs.
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(inner);

        // ── LEFT: phases ──
        let left_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(0),
                Constraint::Length(3),
            ])
            .split(chunks[0]);

        // Progress bar.
        let total = s.phases.len();
        let done = s
            .phases
            .iter()
            .filter(|p| matches!(p.status, PhaseStatus::Done))
            .count();
        let running = s
            .phases
            .iter()
            .filter(|p| matches!(p.status, PhaseStatus::Running))
            .count();
        let gauge = Gauge::default()
            .block(Block::default().title(" PROGRESS ").borders(Borders::ALL))
            .gauge_style(Style::default().fg(Color::Cyan))
            .ratio(done as f64 / total.max(1) as f64)
            .label(format!(
                "{} / {} phases  ({} running)",
                done, total, running
            ));
        f.render_widget(gauge, left_chunks[0]);

        // Phase list.
        let phase_items: Vec<ListItem> = s
            .phases
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let (icon, color) = match &p.status {
                    PhaseStatus::Pending => ("…", Color::DarkGray),
                    PhaseStatus::Running => ("▶", Color::Cyan),
                    PhaseStatus::Done => ("✔", Color::Green),
                    PhaseStatus::Skipped(_r) => ("–", Color::Yellow),
                    PhaseStatus::Failed(_r) => ("✖", Color::Red),
                };
                let summary = if p.summary.is_empty() {
                    "".into()
                } else {
                    format!(" — {}", p.summary)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{} [{:>2}/{}] ", icon, i + 1, total),
                        Style::default().fg(color),
                    ),
                    Span::styled(
                        &p.name,
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(summary, Style::default().fg(Color::DarkGray)),
                ]))
            })
            .collect();

        let phase_list = List::new(phase_items).block(
            Block::default()
                .title(" PHASES ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(phase_list, left_chunks[1]);

        // AI status.
        let ai_status = if s.ai_thinking {
            "🤔 thinking…".into()
        } else if let Some(note) = &s.ai_note {
            format!("🤖 {}", note)
        } else {
            "".into()
        };
        f.render_widget(
            Paragraph::new(ai_status).style(Style::default().fg(Color::Yellow)),
            left_chunks[2],
        );

        // ── RIGHT: reasoning / findings / logs ──
        let right_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(35),
                Constraint::Percentage(35),
                Constraint::Percentage(30),
            ])
            .split(chunks[1]);

        // Agent reasoning.
        let reasoning_items: Vec<ListItem> = s
            .agent_reasoning
            .iter()
            .rev()
            .take(10)
            .map(|r| {
                ListItem::new(Line::from(Span::styled(
                    r,
                    Style::default().fg(Color::Cyan),
                )))
            })
            .collect();
        let reasoning_list = List::new(reasoning_items).block(
            Block::default()
                .title(" AGENT REASONING ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(reasoning_list, right_chunks[0]);

        // Findings feed.
        let finding_items: Vec<ListItem> = s
            .findings
            .iter()
            .rev()
            .take(12)
            .map(|f| {
                let color = match f.severity {
                    Severity::Critical => Color::Red,
                    Severity::High => Color::LightRed,
                    Severity::Medium => Color::Yellow,
                    Severity::Low => Color::Cyan,
                    Severity::Info => Color::DarkGray,
                };
                // Signals are attack-surface evidence, not validated
                // vulnerabilities — they are dimmed and marked with a
                // middot so the feed cannot be misread as a findings list.
                let is_signal = f.kind == crate::state::FindingKind::Signal;
                let dim = if is_signal {
                    Modifier::DIM
                } else {
                    Modifier::empty()
                };
                let marker = if is_signal { "· " } else { "● " };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", f.severity.label()),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{}{}", marker, f.category),
                        Style::default().fg(color).add_modifier(dim),
                    ),
                    Span::styled("  ", Style::default()),
                    Span::styled(
                        &f.title,
                        Style::default().fg(if is_signal {
                            Color::DarkGray
                        } else {
                            Color::White
                        }),
                    ),
                ]))
            })
            .collect();
        let n_vulns = s
            .findings
            .iter()
            .filter(|f| f.kind == crate::state::FindingKind::Vulnerability)
            .count();
        let n_signals = s.findings.len().saturating_sub(n_vulns);
        let finding_list = List::new(finding_items).block(
            Block::default()
                .title(format!(
                    " FINDINGS ({}) · SIGNALS ({}) ",
                    n_vulns, n_signals
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(finding_list, right_chunks[1]);

        // Logs.
        let log_items: Vec<ListItem> = s
            .logs
            .iter()
            .rev()
            .take(15)
            .map(|l| {
                ListItem::new(Line::from(Span::styled(
                    l,
                    Style::default().fg(Color::DarkGray),
                )))
            })
            .collect();
        let log_list = List::new(log_items).block(
            Block::default()
                .title(" LOGS ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(log_list, right_chunks[2]);
    }

    // ──────────────────────────────────────────────────────────────────────
    // RESULTS BROWSER
    // ──────────────────────────────────────────────────────────────────────

    async fn handle_results_key(&mut self, key: KeyEvent) -> Result<()> {
        match key.code {
            KeyCode::Tab => {
                self.results_tab = match self.results_tab {
                    ResultsTab::Summary => ResultsTab::Findings,
                    ResultsTab::Findings => ResultsTab::Adjudication,
                    ResultsTab::Adjudication => ResultsTab::SubAgents,
                    ResultsTab::SubAgents => ResultsTab::AttackPaths,
                    ResultsTab::AttackPaths => ResultsTab::ExploitationRecs,
                    ResultsTab::ExploitationRecs => ResultsTab::Evidence,
                    ResultsTab::Evidence => ResultsTab::RawJson,
                    ResultsTab::RawJson => ResultsTab::Skills,
                    ResultsTab::Skills => ResultsTab::Summary,
                };
                self.findings_table_state = TableState::default();
                self.evidence_scroll = 0;
            }
            KeyCode::BackTab => {
                self.results_tab = match self.results_tab {
                    ResultsTab::Summary => ResultsTab::Skills,
                    ResultsTab::Findings => ResultsTab::Summary,
                    ResultsTab::Adjudication => ResultsTab::Findings,
                    ResultsTab::SubAgents => ResultsTab::Adjudication,
                    ResultsTab::AttackPaths => ResultsTab::SubAgents,
                    ResultsTab::ExploitationRecs => ResultsTab::AttackPaths,
                    ResultsTab::Evidence => ResultsTab::ExploitationRecs,
                    ResultsTab::RawJson => ResultsTab::Evidence,
                    ResultsTab::Skills => ResultsTab::RawJson,
                };
            }
            KeyCode::Up => match self.results_tab {
                ResultsTab::Findings => {
                    let i = self.findings_table_state.selected().unwrap_or(0);
                    if i > 0 {
                        self.findings_table_state.select(Some(i - 1));
                    }
                }
                ResultsTab::Evidence | ResultsTab::RawJson => {
                    if self.evidence_scroll > 0 {
                        self.evidence_scroll -= 1;
                    }
                }
                _ => {}
            },
            KeyCode::Down => match self.results_tab {
                ResultsTab::Findings => {
                    let i = self.findings_table_state.selected().unwrap_or(0);
                    if let Some(Ok(ReconResults { vulns, .. })) = &self.scan_result {
                        if i + 1 < vulns.len() {
                            self.findings_table_state.select(Some(i + 1));
                        }
                    }
                }
                ResultsTab::Evidence | ResultsTab::RawJson => {
                    if let Some(Ok(ReconResults { vulns, .. })) = &self.scan_result {
                        if self.evidence_scroll + 1 < vulns.len() * 20 {
                            self.evidence_scroll += 1;
                        }
                    }
                }
                _ => {}
            },
            KeyCode::Enter => match self.results_tab {
                ResultsTab::Findings => {
                    // Copy selected finding command/evidence? Not yet.
                }
                ResultsTab::AttackPaths => {
                    // Could copy command.
                }
                ResultsTab::ExploitationRecs => {
                    // Could copy command.
                }
                _ => {}
            },
            KeyCode::Char('e') => {
                // Export findings to CSV/JSON.
                self.export_results().await?;
            }
            KeyCode::Char('r') => {
                // Re-scan? Go back to mode select.
                self.scan_started = false;
                self.scan_result = None;
                self.screen = Screen::ModeSelect;
            }
            _ => {}
        }
        Ok(())
    }

    /// Export the engagement to the reports folder.
    ///
    /// The export is the **full report set**, not a pair of loose files:
    /// `report.html` (the shareable graphical deliverable), `report.md`,
    /// `findings.json`, `findings.csv`, the graph exports and the §30
    /// persistent assessment tree — all inside one
    /// `nightcrawler_<target>_<timestamp>/` folder under the output
    /// directory.
    ///
    /// This used to hand-roll a flat CSV+JSON write into the output
    /// directory. That produced two files with no folder and no graphical
    /// report, so the operator's shareable HTML deliverable was invisible
    /// from the TUI even though the scan itself had written one. The TUI
    /// now calls the same [`crate::report::write_reports`] the CLI calls,
    /// so both paths produce the same artefacts.
    async fn export_results(&mut self) -> Result<()> {
        // Clone out of `self.scan_result` so the borrow of `self` ends
        // before the status message is written.
        let results = match self.scan_result.as_ref() {
            Some(Ok(r)) => r.clone(),
            Some(Err(e)) => {
                self.error_msg = Some(format!("Nothing to export: {}", e));
                return Ok(());
            }
            None => {
                self.error_msg = Some("Nothing to export — no results yet".into());
                return Ok(());
            }
        };

        let dir = std::path::Path::new(&self.cli_opts.output_dir);
        std::fs::create_dir_all(dir)?;

        match crate::report::write_reports(&results, dir, None) {
            Ok(html) => {
                let html = html.to_string_lossy().to_string();
                let folder = std::path::Path::new(&html)
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| dir.display().to_string());
                self.report_path = Some(html.clone());
                self.status_msg = Some(format!(
                    "Exported graphical report + CSV + JSON → {}",
                    folder
                ));
                self.shared
                    .agent_reason(&format!("Graphical report written to {}", html));
            }
            Err(e) => {
                self.error_msg = Some(format!("Export failed: {}", e));
            }
        }
        Ok(())
    }

    fn render_results(&mut self, f: &mut Frame, area: Rect) {
        let Some(Ok(results)) = &self.scan_result else {
            let msg = match &self.scan_result {
                Some(Err(e)) => format!("Scan failed: {}", e),
                _ => "No results".into(),
            };
            let p = Paragraph::new(msg)
                .style(Style::default().fg(Color::Red))
                .block(Block::default().title(" RESULTS ").borders(Borders::ALL))
                .alignment(Alignment::Center);
            f.render_widget(p, area);
            return;
        };

        let title = format!(" RESULTS · {} ", results.target.input);
        let block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(0),
                Constraint::Length(3),
            ])
            .split(inner);

        // Tab bar.
        let tabs = Tabs::new(vec![
            "Summary",
            "Findings",
            "Adjudication",
            "Sub-Agents",
            "Attack Paths",
            "Exploitation Recs",
            "Evidence",
            "Raw JSON",
            "Skills",
        ])
        .select(match self.results_tab {
            ResultsTab::Summary => 0,
            ResultsTab::Findings => 1,
            ResultsTab::Adjudication => 2,
            ResultsTab::SubAgents => 3,
            ResultsTab::AttackPaths => 4,
            ResultsTab::ExploitationRecs => 5,
            ResultsTab::Evidence => 6,
            ResultsTab::RawJson => 7,
            ResultsTab::Skills => 8,
        })
        .block(Block::default().borders(Borders::BOTTOM))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .divider(" │ ");
        f.render_widget(tabs, chunks[0]);

        // Content. The table state is moved out temporarily so the tab
        // renderers can all take `&self` (avoiding a whole-struct mutable
        // borrow while `results` is borrowed from `self.scan_result`).
        let mut table_state = std::mem::take(&mut self.findings_table_state);
        match self.results_tab {
            ResultsTab::Summary => self.render_summary_tab(f, chunks[1], results),
            ResultsTab::Findings => {
                self.render_findings_tab(f, chunks[1], results, &mut table_state)
            }
            ResultsTab::Adjudication => self.render_adjudication_tab(f, chunks[1], results),
            ResultsTab::SubAgents => self.render_subagents_tab(f, chunks[1], results),
            ResultsTab::AttackPaths => self.render_attack_paths_tab(f, chunks[1], results),
            ResultsTab::ExploitationRecs => {
                self.render_exploitation_recs_tab(f, chunks[1], results)
            }
            ResultsTab::Evidence => self.render_evidence_tab(f, chunks[1], results),
            ResultsTab::RawJson => self.render_raw_json_tab(f, chunks[1], results),
            ResultsTab::Skills => self.render_skills_tab(f, chunks[1], results),
        }
        self.findings_table_state = table_state;

        // Footer.
        let (status, status_color) = self.status_line("");
        let help = "Tab/Shift+Tab switch · ↑/Down scroll · Enter copy · E export HTML/CSV/JSON · R re-scan · Esc back";
        let footer_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(chunks[2]);
        f.render_widget(
            Paragraph::new(status)
                .style(Style::default().fg(status_color))
                .wrap(Wrap { trim: true }),
            footer_chunks[0],
        );
        f.render_widget(
            Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
            footer_chunks[1],
        );
    }

    fn render_summary_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);

        // Left: counts.
        let mut sev_counts = HashMap::new();
        for v in &r.vulns {
            *sev_counts.entry(v.severity).or_insert(0) += 1;
        }
        let c_crit = sev_counts.get(&Severity::Critical).copied().unwrap_or(0);
        let c_high = sev_counts.get(&Severity::High).copied().unwrap_or(0);
        let c_med = sev_counts.get(&Severity::Medium).copied().unwrap_or(0);
        let c_low = sev_counts.get(&Severity::Low).copied().unwrap_or(0);
        let c_info = sev_counts.get(&Severity::Info).copied().unwrap_or(0);

        let mut left_text = vec![
            Line::from(vec![
                Span::styled("Target: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    &r.target.input,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Duration: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{}s", r.meta.duration_secs),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(vec![
                Span::styled("Model: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    r.ai_model.as_deref().unwrap_or("deterministic"),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "FINDINGS BY SEVERITY",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled("  Critical: ", Style::default().fg(Color::Red)),
                Span::styled(
                    c_crit.to_string(),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  High:     ", Style::default().fg(Color::LightRed)),
                Span::styled(
                    c_high.to_string(),
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Medium:   ", Style::default().fg(Color::Yellow)),
                Span::styled(
                    c_med.to_string(),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Low:      ", Style::default().fg(Color::Cyan)),
                Span::styled(
                    c_low.to_string(),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Info:     ", Style::default().fg(Color::DarkGray)),
                Span::styled(c_info.to_string(), Style::default().fg(Color::DarkGray)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("Total: ", Style::default().fg(Color::White)),
                Span::styled(
                    r.vulns.len().to_string(),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "RED-TEAM OPERATIONS",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled(
                    "  SQLi:              ",
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    r.redteam.sqli.len().to_string(),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "  XSS:               ",
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    r.redteam.xss.len().to_string(),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "  Access Control:    ",
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    r.redteam.access_control.len().to_string(),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "  Enumeration:       ",
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    r.redteam.enumeration.len().to_string(),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    "  Server-Side Inj:   ",
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    r.redteam.injection.len().to_string(),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "GRAPHICAL REPORT",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )),
        ];
        // The graphical HTML report is the shareable deliverable. The
        // terminal can show counts; it cannot show an attack-surface graph,
        // a kill-chain graph or an interactive findings table. Say where the
        // report is, so the operator opens it instead of squinting at the
        // TUI and concluding the export produced "only CSV and JSON".
        match self.report_path.as_deref() {
            Some(p) => {
                left_text.push(Line::from(vec![
                    Span::styled("  ", Style::default()),
                    Span::styled(p, Style::default().fg(Color::Green)),
                ]));
                left_text.push(Line::from(Span::styled(
                    "  open report.html in a browser — share it",
                    Style::default().fg(Color::DarkGray),
                )));
            }
            None => {
                left_text.push(Line::from(Span::styled(
                    "  (not exported yet — press E)",
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
        let left = Paragraph::new(left_text)
            .block(
                Block::default()
                    .title(" SUMMARY ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true });
        f.render_widget(left, chunks[0]);

        // Right: ports / services / top attack paths.
        let mut right_lines = vec![Line::from(Span::styled(
            "OPEN PORTS",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ))];
        for p in &r.ports {
            if p.open {
                right_lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {}/{} ", p.port, p.proto),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::styled(&p.service, Style::default().fg(Color::White)),
                    p.product
                        .as_ref()
                        .map(|pr| {
                            Span::styled(
                                format!(" ({} {})", pr, p.version.as_deref().unwrap_or("")),
                                Style::default().fg(Color::DarkGray),
                            )
                        })
                        .unwrap_or(Span::raw("")),
                ]));
            }
        }
        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled(
            "TOP ATTACK PATHS",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        )));
        if r.attack_paths.is_empty() {
            right_lines.push(Line::from(Span::styled(
                "  (none generated)",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            for (i, ap) in r.attack_paths.iter().take(5).enumerate() {
                right_lines.push(Line::from(vec![
                    Span::styled(format!("  {}. ", i + 1), Style::default().fg(Color::Yellow)),
                    Span::styled(
                        &ap.name,
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" [{}]", ap.severity.label()),
                        Style::default().fg(match ap.severity {
                            Severity::Critical => Color::Red,
                            Severity::High => Color::LightRed,
                            Severity::Medium => Color::Yellow,
                            Severity::Low => Color::Cyan,
                            Severity::Info => Color::DarkGray,
                        }),
                    ),
                ]));
            }
        }

        let right = Paragraph::new(right_lines)
            .block(
                Block::default()
                    .title(" DETAILS ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true });
        f.render_widget(right, chunks[1]);
    }

    fn render_findings_tab(
        &self,
        f: &mut Frame,
        area: Rect,
        r: &ReconResults,
        table_state: &mut TableState,
    ) {
        // Which findings the judge actually ruled on. The confidence a
        // finding carries after adjudication is the *judged* confidence,
        // so the table has to say so — otherwise a reader cannot tell a
        // confidence the engine recorded from one the judge assigned.
        let judged: Vec<&str> = r
            .adjudication
            .as_ref()
            .map(|adj| {
                let mut names: Vec<&str> = adj.upheld.iter().map(|j| j.finding.as_str()).collect();
                names.extend(adj.rejected.iter().map(|j| j.title.as_str()));
                names
            })
            .unwrap_or_default();

        let rows: Vec<Row> = r
            .vulns
            .iter()
            .enumerate()
            .map(|(_i, v)| {
                let sev_color = match v.severity {
                    Severity::Critical => Color::Red,
                    Severity::High => Color::LightRed,
                    Severity::Medium => Color::Yellow,
                    Severity::Low => Color::Cyan,
                    Severity::Info => Color::DarkGray,
                };
                let was_judged = judged.iter().any(|t| *t == v.title);
                // The adjudicated confidence is the one in the register —
                // `run_adjudication()` writes the judge's verdict back
                // into it — so the cell shows the judged value and a
                // scales marker says where it came from.
                let confidence_text = if was_judged {
                    format!("⚖ {}", v.confidence)
                } else {
                    v.confidence.clone()
                };
                Row::new(vec![
                    Cell::from(v.severity.label()),
                    Cell::from(v.title.clone()),
                    Cell::from(confidence_text)
                        .style(Style::default().fg(confidence_color(&v.confidence))),
                    Cell::from(v.cve.clone().unwrap_or_else(|| "-".into())),
                    Cell::from(v.affected.clone()),
                    Cell::from(v.evidence.clone()),
                    Cell::from(v.description.clone()),
                    Cell::from(
                        v.remediation_priority
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".into()),
                    ),
                ])
                .style(Style::default().fg(sev_color))
            })
            .collect();

        let widths = [
            Constraint::Length(6),
            Constraint::Min(20),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Min(15),
            Constraint::Min(20),
            Constraint::Min(30),
            Constraint::Length(4),
        ];

        let table = Table::new(rows, widths)
            .header(
                Row::new(vec![
                    "SEV",
                    "TITLE",
                    "CONFIDENCE",
                    "CVE",
                    "AFFECTED",
                    "EVIDENCE",
                    "DESCRIPTION",
                    "PRIO",
                ])
                .style(
                    Style::default()
                        .fg(Color::Magenta)
                        .add_modifier(Modifier::BOLD),
                ),
            )
            .block(
                Block::default()
                    .title(format!(
                        " FINDINGS ({}) — ⚖ = adjudicated by the judge ",
                        r.vulns.len()
                    ))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            )
            .column_spacing(1);

        f.render_stateful_widget(table, area, table_state);
    }

    /// The finding adjudication — prosecutor, defender, judge.
    ///
    /// The operator has to be able to audit *how* a verdict was reached,
    /// not only read it. A finding that survived because the judge cited
    /// recorded evidence and a finding that survived because the engine's
    /// deterministic gate allowed it are different claims, and the tab
    /// says which one applies.
    fn render_adjudication_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let mut lines: Vec<Line> = Vec::new();

        let Some(adj) = &r.adjudication else {
            lines.push(Line::from(Span::styled(
                "No adjudication was recorded — this run had no candidate findings, or no model \
                 was available to argue the case.",
                Style::default().fg(Color::DarkGray),
            )));
            let p = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" FINDING ADJUDICATION ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::DarkGray)),
                )
                .wrap(Wrap { trim: true });
            f.render_widget(p, area);
            return;
        };

        lines.push(Line::from(vec![
            Span::styled("Verdict authority: ", Style::default().fg(Color::DarkGray)),
            Span::styled(&adj.judged_by, Style::default().fg(Color::Cyan)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Outcome: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                &adj.summary,
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(""));

        // Upheld findings.
        lines.push(Line::from(Span::styled(
            "UPHELD",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )));
        if adj.upheld.is_empty() {
            lines.push(Line::from(Span::styled(
                "  (none)",
                Style::default().fg(Color::DarkGray),
            )));
        }
        for j in &adj.upheld {
            let colour = confidence_color(&j.confidence);
            lines.push(Line::from(vec![
                Span::styled("  ⚖ ", Style::default().fg(Color::Cyan)),
                Span::styled(
                    &j.finding,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" [{}]", j.confidence),
                    Style::default().fg(colour).add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!("      {}", j.rationale),
                Style::default().fg(Color::Gray),
            )));
            // The judge's citations are shown so the operator can check
            // them rather than take the verdict on trust. A judgement with
            // no citation was decided by the engine's evidence gate.
            if j.evidence.is_empty() {
                lines.push(Line::from(Span::styled(
                    "      decided by: engine evidence gate (no model citation)",
                    Style::default().fg(Color::DarkGray),
                )));
            } else {
                for e in &j.evidence {
                    lines.push(Line::from(Span::styled(
                        format!("      cited: {}", e),
                        Style::default().fg(Color::Cyan),
                    )));
                }
            }
            if let Some(who) = j.attributed_to.as_deref() {
                lines.push(Line::from(Span::styled(
                    format!("      established by: {}", who),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
        lines.push(Line::from(""));

        // Rejected findings.
        lines.push(Line::from(Span::styled(
            "REJECTED",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
        if adj.rejected.is_empty() {
            lines.push(Line::from(Span::styled(
                "  (none)",
                Style::default().fg(Color::DarkGray),
            )));
        }
        for j in &adj.rejected {
            lines.push(Line::from(vec![
                Span::styled("  ✖ ", Style::default().fg(Color::Red)),
                Span::styled(
                    &j.title,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" [{} claimed]", j.original_confidence),
                    Style::default().fg(Color::DarkGray),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!("      {}", j.reason),
                Style::default().fg(Color::Gray),
            )));
            if !j.prosecution.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("      prosecution: {}", j.prosecution),
                    Style::default().fg(Color::DarkGray),
                )));
            }
            if !j.defence.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("      defence:     {}", j.defence),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }

        // Candidates the register held but the exchange did not mention
        // are still shown: a candidate that was silently dropped is
        // exactly the kind of inaccuracy this gate exists to prevent.
        //
        // The comparison is **count-based per title**, because two probes
        // can legitimately produce findings with the same title. Matching
        // on the title alone would see one upheld judgement with that
        // title and conclude that both copies were reviewed, hiding the
        // one that was never argued.
        let mut register_counts: HashMap<&str, usize> = HashMap::new();
        for v in &r.vulns {
            *register_counts.entry(v.title.as_str()).or_insert(0) += 1;
        }
        let mut judged_counts: HashMap<&str, usize> = HashMap::new();
        for j in &adj.upheld {
            *judged_counts.entry(j.finding.as_str()).or_insert(0) += 1;
        }
        for j in &adj.rejected {
            // A rejected candidate was argued and thrown out, so it counts
            // as reviewed for the purpose of this list.
            *judged_counts.entry(j.title.as_str()).or_insert(0) += 1;
        }
        let unmentioned: Vec<&crate::types::VulnFinding> = r
            .vulns
            .iter()
            .filter(|v| {
                let judged = judged_counts.get(v.title.as_str()).copied().unwrap_or(0);
                let held = register_counts.get(v.title.as_str()).copied().unwrap_or(0);
                judged < held
            })
            .collect();
        if !unmentioned.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "NOT REVIEWED",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
            for v in unmentioned {
                lines.push(Line::from(Span::styled(
                    format!("  • {} [{}]", v.title, v.confidence),
                    Style::default().fg(Color::Yellow),
                )));
            }
        }

        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" FINDING ADJUDICATION — PROSECUTOR · DEFENDER · JUDGE ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true });
        f.render_widget(p, area);
    }

    /// The specialist sub-agents the planner spawned.
    fn render_subagents_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let mut lines: Vec<Line> = Vec::new();

        if r.subagents.is_empty() {
            lines.push(Line::from(Span::styled(
                "No sub-agents were created in this engagement — the planner kept every question \
                 in the main context.",
                Style::default().fg(Color::DarkGray),
            )));
        }

        for run in &r.subagents {
            let status_colour = match run.status {
                crate::subagent::SubAgentStatus::Completed => Color::Green,
                crate::subagent::SubAgentStatus::Running => Color::Cyan,
                crate::subagent::SubAgentStatus::Planned => Color::Blue,
                crate::subagent::SubAgentStatus::Failed => Color::Yellow,
                crate::subagent::SubAgentStatus::Rejected => Color::Red,
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("🤖 {} ", run.name),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("[{}]", run.status.label()),
                    Style::default()
                        .fg(status_colour)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            if !run.role.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("   Role: {}", run.role),
                    Style::default().fg(Color::DarkGray),
                )));
            }
            if !run.objective.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("   Objective: {}", run.objective),
                    Style::default().fg(Color::White),
                )));
            }
            if !run.actions_allowed.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("   Vocabulary: {}", run.actions_allowed.join(", ")),
                    Style::default().fg(Color::DarkGray),
                )));
            }
            for step in &run.steps {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("   {}. ", step.order),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(&step.action, Style::default().fg(Color::White)),
                    Span::styled(
                        format!(" — {}", step.rationale),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]));
                if !step.outcome.is_empty() {
                    lines.push(Line::from(Span::styled(
                        format!("      outcome: {}", step.outcome),
                        Style::default().fg(Color::Gray),
                    )));
                }
                if !step.findings.is_empty() {
                    lines.push(Line::from(Span::styled(
                        format!("      findings: {}", step.findings.join(", ")),
                        Style::default().fg(Color::Green),
                    )));
                }
            }
            if !run.findings.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("   Established: {}", run.findings.join(", ")),
                    Style::default().fg(Color::Green),
                )));
            }
            if !run.note.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!("   Note: {}", run.note),
                    Style::default().fg(Color::DarkGray),
                )));
            }
            lines.push(Line::from(""));
        }

        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" SUB-AGENTS (SPECIALIST WORKERS) ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true });
        f.render_widget(p, area);
    }

    fn render_attack_paths_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let lines: Vec<Line> = if r.attack_paths.is_empty() {
            vec![Line::from(Span::styled(
                "No attack paths generated",
                Style::default().fg(Color::DarkGray),
            ))]
        } else {
            r.attack_paths
                .iter()
                .flat_map(|ap| {
                    let sev_color = match ap.severity {
                        Severity::Critical => Color::Red,
                        Severity::High => Color::LightRed,
                        Severity::Medium => Color::Yellow,
                        Severity::Low => Color::Cyan,
                        Severity::Info => Color::DarkGray,
                    };
                    let mut ls = vec![
                        Line::from(vec![
                            Span::styled(
                                &ap.name,
                                Style::default().fg(sev_color).add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                format!(" [{}]", ap.severity.label()),
                                Style::default().fg(sev_color),
                            ),
                        ]),
                        Line::from(Span::styled(
                            &ap.description,
                            Style::default().fg(Color::White),
                        )),
                        Line::from(Span::styled(
                            format!("Confidence: {}", ap.confidence),
                            Style::default().fg(Color::DarkGray),
                        )),
                    ];
                    for step in &ap.steps {
                        ls.push(Line::from(vec![
                            Span::styled(
                                format!("  {}. ", step.order),
                                Style::default().fg(Color::Yellow),
                            ),
                            Span::styled(
                                &step.title,
                                Style::default()
                                    .fg(Color::White)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(": ", Style::default()),
                            Span::styled(&step.description, Style::default().fg(Color::DarkGray)),
                        ]));
                        if let Some(cmd) = &step.command {
                            ls.push(Line::from(Span::styled(
                                format!("      cmd: {}", cmd),
                                Style::default().fg(Color::Cyan),
                            )));
                        }
                    }
                    ls.push(Line::from(""));
                    ls
                })
                .collect()
        };

        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" ATTACK PATHS ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true });
        f.render_widget(p, area);
    }

    fn render_exploitation_recs_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let lines: Vec<Line> = if r.exploitation_recommendations.is_empty() {
            vec![Line::from(Span::styled(
                "No exploitation recommendations",
                Style::default().fg(Color::DarkGray),
            ))]
        } else {
            r.exploitation_recommendations
                .iter()
                .flat_map(|rec| {
                    let ls = vec![
                        Line::from(vec![
                            Span::styled(
                                &rec.title,
                                Style::default()
                                    .fg(Color::Cyan)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                format!(" (priority {})", rec.priority),
                                Style::default().fg(Color::Yellow),
                            ),
                        ]),
                        Line::from(Span::styled(
                            &rec.description,
                            Style::default().fg(Color::White),
                        )),
                        Line::from(vec![
                            Span::styled("Tool: ", Style::default().fg(Color::DarkGray)),
                            Span::styled(&rec.tool, Style::default().fg(Color::Cyan)),
                        ]),
                        Line::from(vec![
                            Span::styled("Command: ", Style::default().fg(Color::DarkGray)),
                            Span::styled(&rec.command, Style::default().fg(Color::Green)),
                        ]),
                        Line::from(vec![
                            Span::styled("Validates: ", Style::default().fg(Color::DarkGray)),
                            Span::styled(&rec.validates, Style::default().fg(Color::Yellow)),
                        ]),
                        Line::from(vec![
                            Span::styled("Risk: ", Style::default().fg(Color::DarkGray)),
                            Span::styled(&rec.risk, Style::default().fg(Color::Red)),
                        ]),
                        Line::from(""),
                    ];
                    ls
                })
                .collect()
        };

        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" EXPLOITATION RECOMMENDATIONS ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true });
        f.render_widget(p, area);
    }

    fn render_evidence_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let lines: Vec<Line> = r
            .vulns
            .iter()
            .flat_map(|v| {
                vec![
                    Line::from(vec![
                        Span::styled(
                            &v.title,
                            Style::default()
                                .fg(Color::Cyan)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(" [{}]", v.severity.label()),
                            Style::default().fg(match v.severity {
                                Severity::Critical => Color::Red,
                                Severity::High => Color::LightRed,
                                Severity::Medium => Color::Yellow,
                                Severity::Low => Color::Cyan,
                                Severity::Info => Color::DarkGray,
                            }),
                        ),
                    ]),
                    Line::from(Span::styled(&v.evidence, Style::default().fg(Color::White))),
                    Line::from(""),
                ]
            })
            .collect();

        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" EVIDENCE ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true })
            .scroll((self.evidence_scroll as u16, 0));
        f.render_widget(p, area);
    }

    fn render_raw_json_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let json = serde_json::to_string_pretty(r).unwrap_or_else(|_| "{}".into());
        let p = Paragraph::new(json)
            .block(
                Block::default()
                    .title(" RAW JSON ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: true })
            .scroll((self.evidence_scroll as u16, 0));
        f.render_widget(p, area);
    }

    fn render_skills_tab(&self, f: &mut Frame, area: Rect, r: &ReconResults) {
        let block = Block::default()
            .title(" SKILLS EXECUTED ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Magenta));

        let inner = block.inner(area);
        f.render_widget(block, area);

        if !self.task_mode {
            let p = Paragraph::new(
                "Skills tab only available in task-driven mode.\nUse Task Entry (T key from Mode Select) to start a task-driven scan."
            )
            .style(Style::default().fg(Color::Yellow))
            .block(Block::default().borders(Borders::ALL).title(" SKILLS "))
            .wrap(Wrap { trim: true })
            .alignment(Alignment::Center);
            f.render_widget(p, area);
            return;
        }

        let skills = r.redteam.exploit.clone(); // Exploit findings = skills executed
        if skills.is_empty() {
            let p = Paragraph::new("No skills executed in this scan.\nRun a task-driven scan with an objective to see skills here.")
                .style(Style::default().fg(Color::DarkGray))
                .block(Block::default().borders(Borders::ALL).title(" SKILLS "))
                .wrap(Wrap { trim: true })
                .alignment(Alignment::Center);
            f.render_widget(p, area);
            return;
        }

        let mut rows = Vec::new();
        for (i, skill) in skills.iter().enumerate() {
            let severity_style = match skill.severity {
                Severity::Critical => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                Severity::High => Style::default().fg(Color::Red),
                Severity::Medium => Style::default().fg(Color::Yellow),
                Severity::Low => Style::default().fg(Color::Cyan),
                Severity::Info => Style::default().fg(Color::DarkGray),
            };
            rows.push(Row::new(vec![
                Cell::from((i + 1).to_string()),
                Cell::from(skill.technique.clone()),
                Cell::from(skill.target_url.clone()),
                Cell::from(skill.payload.clone()),
                Cell::from(skill.confidence.clone()).style(severity_style),
                Cell::from(skill.evidence.clone()),
            ]));
        }

        let header = Row::new(vec!["#", "Technique", "Target", "Payload", "Confidence", "Evidence"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .bottom_margin(1);

        let table = Table::new(
            rows,
            [
                Constraint::Length(3),
                Constraint::Percentage(20),
                Constraint::Percentage(25),
                Constraint::Percentage(20),
                Constraint::Percentage(15),
                Constraint::Percentage(20),
            ],
        )
        .header(header)
        .block(
            Block::default()
                .title(" SKILLS EXECUTED ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Magenta)),
        )
        .row_highlight_style(Style::default().bg(Color::DarkGray))
        .widths([
            Constraint::Length(3),
            Constraint::Percentage(20),
            Constraint::Percentage(25),
            Constraint::Percentage(20),
            Constraint::Percentage(15),
            Constraint::Percentage(20),
        ]);

        f.render_stateful_widget(table, inner, &mut TableState::default());
    }

    // ──────────────────────────────────────────────────────────────────────
    // MAIN RENDER DISPATCH
    // ──────────────────────────────────────────────────────────────────────

    fn ui(&mut self, f: &mut Frame) {
        let area = f.area();

        // Global error/status overlay.
        if self.error_msg.is_some() || self.status_msg.is_some() {
            // We'll show it in the screen-specific area.
        }

        match self.screen {
            Screen::ApiKeyEntry => self.render_api_key_entry(f, area),
            Screen::ModelSelect => self.render_model_selection(f, area),
            Screen::TargetEntry => self.render_target_entry(f, area),
            Screen::ModeSelect => self.render_mode_select(f, area),
            Screen::TaskEntry => self.render_task_entry(f, area),
            Screen::SkillMarketplace => self.render_skill_marketplace(f, area),
            Screen::Scanning => self.render_scanning(f, area),
            Screen::Results => self.render_results(f, area),
        }

        // Quit confirmation overlay.
        if self.quit_confirm {
            let popup_area = centered_rect(50, 20, area);
            f.render_widget(Clear, popup_area);
            let block = Block::default()
                .title(" QUIT? ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red));
            let p = Paragraph::new("Press Esc again to quit, or any other key to cancel.")
                .style(Style::default().fg(Color::White))
                .alignment(Alignment::Center)
                .block(block);
            f.render_widget(p, popup_area);
        }
    }
}

/// Red-team module definitions for the mode select screen.
///
/// Each entry says three things, because the operator has to be able to
/// tell *what a module does* from *what it proves* from *whether it
/// exploits*:
///
/// * `desc` — the one-line summary shown in the list;
/// * `probes` — what the module actually sends (the mechanism);
/// * `proves` — what evidence the module produces when it finds
///   something (the finding's proof basis).
///
/// Every one of these modules is an **existence proof**: it sends a
/// bounded, read-only probe and compares the result against a baseline.
/// None of them delivers the payload — payload delivery stays in the
/// separate exploitation-recommendations output, where the operator
/// decides whether to act on it.
const REDTEAM_MODULES: &[RedTeamModule] = &[
    RedTeamModule {
        id: "full",
        name: "Full Red-Team Suite",
        desc: "SQLi + XSS + Access Control + Enumeration + Server-Side Injection",
        probes: "Runs every differential probe set below, one bounded request per candidate \
                 surface, each compared against an unmodified baseline.",
        proves: "Which of the five risk classes actually differ from the baseline on this \
                 target — and, for the ones that do, the exact request/response pair.",
    },
    RedTeamModule {
        id: "sqli",
        name: "SQL Injection",
        desc: "Error/boolean/union/time-based differential validation",
        probes: "Paired requests per parameter: one unmodified control, one benign variant \
                 (boolean flip, UNION column count, error trigger, time delay).",
        proves: "A response that measurably differs from its own baseline — and the measured \
                 difference (bytes, status, latency, marker echo).",
    },
    RedTeamModule {
        id: "xss",
        name: "Cross-Site Scripting",
        desc: "Reflected, stored (round-trip), DOM source→sink analysis",
        probes: "A unique marker is injected and then looked for in the response body, in a \
                 stored round-trip, and in the DOM's source→sink flow.",
        proves: "The marker appearing unescaped in a response the target actually served — \
                 with the reflected location quoted.",
    },
    RedTeamModule {
        id: "access_control",
        name: "Broken Access Control / IDOR",
        desc: "Unauth object access, IDOR substitution, method-level authz, path bypass, CORS",
        probes: "One request per object with an identifier that belongs to a different \
                 principal, plus method/path/CORS variations against the same endpoint.",
        proves: "A resource returned to an identity that should not have received it — the \
                 substituted identifier and the returned object quoted.",
    },
    RedTeamModule {
        id: "enumeration",
        name: "Enumeration",
        desc: "Parameter inventory, hidden params, sensitive files, bounded user enum",
        probes: "A bounded request set against the discovered parameter space and the \
                 conventional sensitive-file paths.",
        proves: "Which parameters, paths and identifiers the target actually exposes — and, \
                 where it exceeds its own baseline, by how much.",
    },
    RedTeamModule {
        id: "injection",
        name: "Server-Side Injection",
        desc: "SSTI markers, SSRF loopback differential, command injection, CRLF, open redirect",
        probes: "Paired probes per class: template marker, loopback-only URL, benign command \
                 echo, header split, redirect target swap — each against a baseline.",
        proves: "The class-specific differential: the rendered template, the loopback \
                 response, the echoed command output, the injected header, the swapped target.",
    },
];

struct RedTeamModule {
    id: &'static str,
    name: &'static str,
    desc: &'static str,
    /// What the module sends.
    probes: &'static str,
    /// What evidence the module produces when it finds something.
    proves: &'static str,
}

/// The colour a confidence label is rendered in.
///
/// The ladder is the engine's own (doctrine §5): CONFIRMED is the
/// strongest claim and therefore the most alarming, UNCONFIRMED is the
/// weakest and the least alarming. Getting this backwards would make
/// the terminal shout about a lead and whisper about a proven issue.
fn confidence_color(label: &str) -> Color {
    match label.trim().to_ascii_uppercase().as_str() {
        "CONFIRMED" => Color::Red,
        "LIKELY" => Color::LightRed,
        "POSSIBLE" => Color::Yellow,
        _ => Color::DarkGray,
    }
}

/// Helper to center a rect.
fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

/// Mask an API key for display: first 8 characters + asterisks.
fn key_preview(key: &str) -> String {
    let keep = key.chars().count().min(8);
    if key.is_empty() {
        "(empty)".to_string()
    } else {
        let head: String = key.chars().take(keep).collect();
        format!("{}****", head)
    }
}

/// Put the terminal into raw mode + alternate screen for the TUI.
fn setup_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    terminal.clear()?;
    Ok(terminal)
}

/// Restore the terminal to its pre-TUI state. Always call this on exit so
/// the operator's shell is never left in raw mode.
fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;
    Ok(())
}

/// Public entry point for the TUI.
pub async fn run_tui(target: Option<String>, opts: Opts, cfg: Config) -> Result<()> {
    let target_label = target.clone().unwrap_or_else(|| "Night Crawler".into());
    let shared = SharedState::new(target_label);
    let mut app = App::new(shared, opts, cfg);
    if let Some(t) = target {
        app.target = t;
        app.target_is_domain = !app.target.contains(':')
            && (app.target.contains('.') || app.target.parse::<std::net::IpAddr>().is_err());
    }

    let mut terminal = setup_terminal()?;
    let result = app.run(&mut terminal).await;
    // Always restore the terminal, even if the run failed.
    let restored = restore_terminal(&mut terminal);
    result?;
    restored?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orchestrator::Opts;
    use crate::state::SharedState;

    /// An `App` with no provider configured.
    ///
    /// `api_key` is left as `None` on purpose: `persist_provider()` returns
    /// early in that case, so these tests never touch the operator's real
    /// `~/.config/nightcrawler/provider.toml`.
    fn test_app() -> App {
        let shared = SharedState::new("test".into());
        App::new(shared, Opts::default(), Config::default())
    }

    fn enter() -> KeyEvent {
        KeyEvent::from(KeyCode::Enter)
    }

    #[test]
    fn model_selection_advances_to_target_entry() {
        assert_eq!(screen_after_model_selection(""), Screen::TargetEntry);
        assert_eq!(screen_after_model_selection("   "), Screen::TargetEntry);
    }

    #[test]
    fn model_selection_advances_to_mode_select_when_target_is_known() {
        assert_eq!(
            screen_after_model_selection("127.0.0.1"),
            Screen::ModeSelect
        );
        assert_eq!(
            screen_after_model_selection("example.com"),
            Screen::ModeSelect
        );
    }

    /// Regression: Enter on the model list must move the operator on.
    ///
    /// It used to advance only after a successful *chat* ping, so a key
    /// that could list models but not complete a chat left the operator
    /// stuck on the picker pressing Enter forever. Selection is local and
    /// must never depend on the provider's health.
    #[tokio::test]
    async fn enter_selects_the_model_and_leaves_the_picker() {
        let mut app = test_app();
        app.screen = Screen::ModelSelect;
        app.model_list = vec!["nemotron/first".to_string(), "nemotron/second".to_string()];
        app.model_idx = 1;

        app.handle_model_select_key(enter()).await.unwrap();

        assert_eq!(
            app.screen,
            Screen::TargetEntry,
            "Enter must leave the model picker even when no provider is configured"
        );
        assert!(
            app.status_msg
                .as_deref()
                .unwrap_or("")
                .contains("nemotron/second"),
            "the selected model must be named in the status line"
        );
    }

    /// Same regression, with a target already known: the operator goes
    /// straight to the engine/module picker.
    #[tokio::test]
    async fn enter_selects_the_model_and_advances_past_the_picker_with_a_target() {
        let mut app = test_app();
        app.screen = Screen::ModelSelect;
        app.target = "127.0.0.1".into();
        app.model_list = vec!["nemotron/first".to_string()];

        app.handle_model_select_key(enter()).await.unwrap();

        assert_eq!(app.screen, Screen::ModeSelect);
    }

    /// A failed background verification is a warning, not an error, and it
    /// must not move the operator off the screen they are on.
    #[tokio::test]
    async fn a_failed_verification_warns_without_blocking_or_moving() {
        let mut app = test_app();
        app.screen = Screen::TargetEntry;

        app.handle_ui_event(UiEvent::VerifyFailed("HTTP 403".into()))
            .await;

        assert_eq!(app.screen, Screen::TargetEntry);
        assert!(
            app.error_msg.is_none(),
            "an advisory failure is not an error"
        );
        assert!(
            app.warn_msg.as_deref().unwrap_or("").contains("HTTP 403"),
            "the failure must still be visible to the operator"
        );
    }

    /// A successful background verification must not re-trigger the
    /// transition — the operator already moved on when they selected.
    #[tokio::test]
    async fn a_successful_verification_does_not_move_the_operator_again() {
        let mut app = test_app();
        app.screen = Screen::TargetEntry;

        app.handle_ui_event(UiEvent::ModelVerified {
            model: "nemotron/first".into(),
            note: "chat verified".into(),
        })
        .await;

        assert_eq!(
            app.screen,
            Screen::TargetEntry,
            "verification is advisory and must not yank the operator to another screen"
        );
        assert!(app.warn_msg.is_none());
    }

    /// The footer must show a hard error in preference to a stale status
    /// message — otherwise a rejected key is displayed as information.
    #[test]
    fn errors_outrank_warnings_and_status_in_the_footer() {
        let mut app = test_app();
        app.status_msg = Some("stale informational line".into());
        app.warn_msg = Some("advisory warning".into());

        let (msg, color) = app.status_line("fallback");
        assert_eq!(msg, "advisory warning");
        assert_eq!(color, Color::Yellow);

        app.error_msg = Some("hard error".into());
        let (msg, color) = app.status_line("fallback");
        assert_eq!(msg, "hard error");
        assert_eq!(color, Color::Red);
    }
}
