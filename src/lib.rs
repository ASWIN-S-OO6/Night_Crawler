//! Night Crawler Library
//!
//! Core library for Night Crawler - scanning, agent, orchestration

pub mod adjudication;
pub mod adsec;
pub mod agent;
pub mod ai;
pub mod assessment;
pub mod config;
pub mod coverage;
pub mod discovery;
pub mod doctrine;
pub mod egress;
pub mod evidence;
pub mod graph;
pub mod modules;
pub mod mutation;
pub mod orchestrator;
pub mod planner;
pub mod report;
pub mod report_dashboard;
pub mod report_html;
pub mod report_view;
pub mod scenario;
pub mod scope;
pub mod state;
pub mod subagent;
pub mod skills;
pub mod surface;
pub mod tui;
pub mod types;
pub mod util;

pub use crate::modules::recursive_agent::run_recursive_agent;
pub use crate::orchestrator::{run_scan, Opts};

pub use crate::config::Config;
pub use crate::coverage::{CoverageEntry, CoverageGap, CoverageLedger, CoverageOutcome};
pub use crate::egress::{EgressGovernor, EgressProfile};
pub use crate::scope::{ScopePolicy, ScopeViolation};
pub use crate::state::SharedState;
pub use crate::types::*;
