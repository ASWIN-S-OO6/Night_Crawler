//! Night Crawler interactive terminal console (TUI).
//!
//! Pure-CLI, full-terminal operator console. No browser, no HTTP server,
//! no GUI toolkit — just ratatui + crossterm drawing into the operator's
//! terminal.
//!
//! Flow:
//!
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

pub mod app;

pub use app::run_tui;
