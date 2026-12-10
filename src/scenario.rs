//! Scenario-aware delegation.
//!
//! A profile says *what kind of thing this is*. A scenario says *what
//! that changes about the work*, and — this is the part that matters —
//! **which questions are independent enough to hand to separate workers**.
//!
//! The doctrine requires breadth before focus (ARTEX §13.1, rule 1): the
//! first move is to map the target's *fundamentally different* surfaces,
//! not to drill into the first interesting one. An edge-fronted target
//! has exactly that property — finding the origin and assessing the
//! edge's own configuration are different questions with different
//! evidence, and answering them one at a time in a single context loses
//! the specialisation.
//!
//! So a scenario carries a **delegation plan**: a bounded set of
//! specialists, each with one question and one granted vocabulary. The
//! engine creates them through the same sub-agent path the planner uses
//! (`src/subagent.rs`), so a scenario specialist is subject to the same
//! rails as any other: the same scope gate, the same egress governor,
//! the same budget, the same step ceiling, and it can never take the
//! `finish` control action.
//!
//! The scenario chooses **which questions to ask**. It never chooses the
//! answers: the specialist's work is still driven by the model, and its
//! findings are still argued down by the adjudication gate before the
//! report is allowed to call them vulnerabilities.

use crate::surface::{EdgeFlavor, TargetProfile};

/// One specialist the scenario wants created.
#[derive(Debug, Clone)]
pub struct ScenarioSpecialist {
    /// The specialist's name.
    pub name: &'static str,
    /// What kind of specialist it is.
    pub role: &'static str,
    /// The single question it must answer.
    pub objective: &'static str,
    /// The primitives it may use.
    ///
    /// The list is intersected with what the engine can actually execute
    /// when the spec is accepted, so a primitive the engine does not have
    /// is simply not granted.
    pub actions: &'static [&'static str],
    /// How many actions it may take.
    pub max_steps: u32,
}

/// A named engagement scenario.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// The scenario's stable key.
    pub key: &'static str,
    /// The scenario's human-readable name.
    pub label: String,
    /// The specialists the scenario wants created.
    pub specialists: &'static [ScenarioSpecialist],
    /// The directions the scenario says are worth taking.
    pub directions: &'static [&'static str],
}

impl Scenario {
    /// The specialist templates as engine-side specifications.
    ///
    /// The vocabulary is intersected with the engine's executable
    /// inventory by `crate::subagent::accept_spec`; this only fills in
    /// the name, role, objective and step budget.
    pub fn specs(&self) -> Vec<crate::subagent::SubAgentSpec> {
        self.specialists
            .iter()
            .map(|s| crate::subagent::SubAgentSpec {
                name: s.name.to_string(),
                role: s.role.to_string(),
                objective: s.objective.to_string(),
                actions: s.actions.iter().map(|a| a.to_string()).collect(),
                max_steps: s.max_steps,
            })
            .collect()
    }
}

/// The specialists for a target that answers through a CDN or WAF edge.
///
/// The order is the order of dependency: the origin hunt comes first
/// because every vulnerability question about the application is
/// unanswerable until the origin is known, and the edge's own
/// configuration is a separate question that can be answered in
/// parallel.
const EDGE_SPECIALISTS: &[ScenarioSpecialist] = &[
    ScenarioSpecialist {
        name: "origin-hunter",
        role: "origin discovery specialist",
        objective: "Find a route to the application that does not go through the edge. Read the \
                     target's own DNS for names the edge does not front (the mail exchanger, the \
                     names in the certificate, subdomains that resolve elsewhere), and report every \
                     candidate address with the evidence that produced it.",
        actions: &[
            "real_ip_behind_cdn",
            "dns_recon",
            "subdomain_enum",
            "tls_capture",
            "port_scan",
        ],
        max_steps: 5,
    },
    ScenarioSpecialist {
        name: "edge-mapper",
        role: "edge configuration specialist",
        objective: "Establish what the edge itself exposes and whether it can be reached around: \
                     the headers it publishes, the status codes it returns, the alternate ports it \
                     answers on, and whether any of them reveal the origin. Report the edge's own \
                     behaviour as evidence.",
        actions: &[
            "surface_probe:http",
            "nse_scan:http",
            "tls_capture",
            "api_discovery",
            "port_scan",
        ],
        max_steps: 4,
    },
    ScenarioSpecialist {
        name: "origin-surface-prober",
        role: "origin surface specialist",
        objective: "Probe the surfaces the origin exposes once one is known: read the services it \
                     answers on and report what they are, using the native protocol probes and the \
                     published-weakness script family for the surface. A clean surface is a result; \
                     say so plainly if nothing answers.",
        actions: &[
            "surface_probe:http",
            "nse_scan:http",
            "port_scan",
            "service_detect",
        ],
        max_steps: 4,
    },
];

/// The directions the edge-fronted scenario changes.
const EDGE_DIRECTIONS: &[&str] = &[
    "The address you are looking at is the edge, not necessarily the origin. A response from the \
     edge is evidence about the edge, never about the application.",
    "Find the origin (or a host the edge does not proxy) BEFORE assessing the application. A clean \
     edge result does not mean a clean application.",
    "Ask the independent questions in parallel: the origin hunt, the edge's own configuration, and \
     the origin's surface once an origin is known.",
];

/// The scenario for a target profile, when the profile has one.
///
/// A profile without a scenario is not an error — most targets have one
/// obvious order of work and the profile's priority list already carries
/// it. The scenario exists for the cases where the target's *kind* implies
/// a decomposition that the priority list cannot express.
pub fn scenario_for(profile: TargetProfile, edge: Option<EdgeFlavor>) -> Option<Scenario> {
    match profile {
        TargetProfile::EdgeFronted => Some(Scenario {
            key: "edge-fronted",
            label: match edge {
                Some(e) => format!("{} edge in front of the origin", e.label()),
                None => "CDN/WAF edge in front of the origin".to_string(),
            },
            specialists: EDGE_SPECIALISTS,
            directions: EDGE_DIRECTIONS,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edge_fronted_target_has_a_delegation_plan() {
        let s = scenario_for(TargetProfile::EdgeFronted, Some(EdgeFlavor::Cloudflare))
            .expect("the edge scenario must exist");
        assert_eq!(s.key, "edge-fronted");
        assert!(s.label.contains("Cloudflare"));
        assert!(!s.specialists.is_empty());
        assert!(!s.directions.is_empty());
    }

    #[test]
    fn the_origin_hunt_comes_first() {
        let s = scenario_for(TargetProfile::EdgeFronted, None).expect("scenario");
        assert_eq!(s.specialists[0].name, "origin-hunter");
        assert!(
            s.specialists[0].actions.contains(&"real_ip_behind_cdn"),
            "the origin hunter must be able to run the origin hunt: {:?}",
            s.specialists[0].actions
        );
    }

    #[test]
    fn the_delegation_plan_is_bounded() {
        let s = scenario_for(TargetProfile::EdgeFronted, None).expect("scenario");
        assert!(
            s.specialists.len() <= crate::subagent::MAX_SUBAGENTS,
            "a scenario may not exceed the engagement's specialist quota"
        );
        for sp in s.specialists.iter() {
            assert!(
                sp.max_steps <= crate::subagent::MAX_SUBAGENT_STEPS,
                "a scenario specialist may not exceed the step ceiling"
            );
        }
    }

    #[test]
    fn an_ordinary_profile_has_no_scenario() {
        assert!(scenario_for(TargetProfile::Web, None).is_none());
        assert!(scenario_for(TargetProfile::FileShare, None).is_none());
    }

    #[test]
    fn the_specs_carry_the_scenario_names() {
        let s = scenario_for(TargetProfile::EdgeFronted, None).expect("scenario");
        let specs = s.specs();
        assert_eq!(specs.len(), s.specialists.len());
        assert_eq!(specs[0].name, "origin-hunter");
        assert!(specs[0].objective.contains("route to the application"));
    }
}
