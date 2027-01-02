//! Skill type definitions for the NightCrawler skill system.
//!
//! A "skill" is a self-contained capability the agent can load and execute:
//! web exploitation, SQL injection, command injection, file reading,
//! credential dumping, lateral movement, etc. Skills can be built-in or
//! downloaded from a skill registry.

use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::SystemTime;

/// A skill definition — metadata about what the skill does and how to run it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillDef {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: SkillCategory,
    pub parameters: Vec<SkillParam>,
    pub source: SkillSource,
    pub version: String,
    pub requires_ai: bool,
    pub min_confidence: String,
}

/// Skill categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SkillCategory {
    Reconnaissance,
    Exploitation,
    PostExploitation,
    Exfiltration,
    CredentialAccess,
    LateralMovement,
    Persistence,
    Evasion,
}

/// A skill parameter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillParam {
    pub name: String,
    pub description: String,
    pub param_type: SkillParamType,
    pub required: bool,
    pub default: Option<String>,
}

/// Skill parameter types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SkillParamType {
    String,
    Integer,
    Boolean,
    Url,
    FilePath,
    Target,
}

/// Where a skill comes from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SkillSource {
    Builtin,
    Local { path: std::path::PathBuf },
    Remote { url: String },
}

/// The result of executing a skill.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillResult {
    pub skill_id: String,
    pub success: bool,
    pub output: String,
    pub data: Option<serde_json::Value>,
    pub evidence: Vec<String>,
    pub error: Option<String>,
    pub executed_at: SystemTime,
}

/// Trait that every skill executor implements.
/// Uses BoxFuture to avoid async-trait dependency.
pub trait SkillExecutor: Send + Sync {
    fn id(&self) -> &str;
    fn category(&self) -> SkillCategory;
    fn can_handle(&self, task: &str, context: &SkillContext) -> bool;
    fn execute<'a>(
        &'a self,
        params: &'a HashMap<String, String>,
        ctx: &'a SkillContext,
    ) -> BoxFuture<'a, SkillResult>;
}

/// Context passed to skill execution.
#[derive(Debug)]
pub struct SkillContext {
    pub target: String,
    pub task: String,
    pub http_client: reqwest::Client,
    pub budget_remaining: usize,
    pub findings_so_far: Vec<String>,
    pub extracted_data: Vec<serde_json::Value>,
}

impl SkillContext {
    pub fn new(target: String, task: String) -> Self {
        Self {
            target,
            task,
            http_client: reqwest::Client::new(),
            budget_remaining: 1000,
            findings_so_far: Vec::new(),
            extracted_data: Vec::new(),
        }
    }
}

/// Skill registry — manages all available skills.
#[derive(Default)]
pub struct SkillRegistry {
    skills: HashMap<String, Box<dyn SkillExecutor>>,
}

impl SkillRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, skill: Box<dyn SkillExecutor>) {
        let id = skill.id().to_string();
        self.skills.insert(id, skill);
    }

    pub fn get(&self, id: &str) -> Option<&Box<dyn SkillExecutor>> {
        self.skills.get(id)
    }

    pub fn list(&self) -> Vec<String> {
        self.skills.keys().cloned().collect()
    }

    pub fn find_for_task(&self, task: &str, ctx: &SkillContext) -> Vec<&Box<dyn SkillExecutor>> {
        self.skills
            .values()
            .filter(|s| s.can_handle(task, ctx))
            .collect()
    }

    pub fn count(&self) -> usize {
        self.skills.len()
    }
}

/// Skill download/install from a remote registry.
pub struct SkillDownloader {
    client: reqwest::Client,
    skills_dir: std::path::PathBuf,
}

impl SkillDownloader {
    pub fn new(skills_dir: std::path::PathBuf) -> Self {
        Self {
            client: reqwest::Client::new(),
            skills_dir,
        }
    }

    pub async fn download(
        &self,
        url: &str,
    ) -> Result<SkillDef, Box<dyn std::error::Error + Send + Sync>> {
        let resp = self.client.get(url).send().await?;
        let body = resp.text().await?;
        let def: SkillDef = serde_json::from_str(&body)?;
        let path = self.skills_dir.join(format!("{}.json", def.id));
        std::fs::create_dir_all(&self.skills_dir)?;
        std::fs::write(&path, &body)?;
        Ok(def)
    }

    pub fn list_local(&self) -> Vec<std::path::PathBuf> {
        if !self.skills_dir.exists() {
            return Vec::new();
        }
        match std::fs::read_dir(&self.skills_dir) {
            Ok(entries) => entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().map_or(false, |ext| ext == "json"))
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}
