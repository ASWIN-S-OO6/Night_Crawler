//! Skill system for NightCrawler.
//!
//! Skills are self-contained capabilities the agent can load and execute:
//! web exploitation, SQL injection, command injection, file reading,
//! credential dumping, etc. Skills can be built-in or downloaded from
//! a skill registry.
//!
//! Usage:
//!   night-crawler <target> --task "find a way into the server and retrieve /etc/passwd"
//!   night-crawler --skills list
//!   night-crawler --skills install https://example.com/skills/mimikatz.json

pub mod builtin;
pub mod types;
pub mod executor;

use crate::skills::types::{
    SkillContext, SkillDef, SkillDownloader, SkillExecutor, SkillRegistry, SkillResult,
};
use futures::future::BoxFuture;
use std::collections::HashMap;

/// The global skill manager.
pub struct SkillManager {
    registry: SkillRegistry,
    downloader: SkillDownloader,
}

impl SkillManager {
    pub fn new(skills_dir: std::path::PathBuf) -> Self {
        let mut registry = SkillRegistry::new();

        // Register built-in skills
        registry.register(Box::new(builtin::WebRecon));
        registry.register(Box::new(builtin::SqlInject));
        registry.register(Box::new(builtin::CommandInject));
        registry.register(Box::new(builtin::FileRead));
        registry.register(Box::new(builtin::CredentialDump));
        registry.register(Box::new(builtin::SshBruteForce));
        registry.register(Box::new(builtin::WebExploit));

        Self {
            registry,
            downloader: SkillDownloader::new(skills_dir),
        }
    }

    pub fn registry(&self) -> &SkillRegistry {
        &self.registry
    }

    pub fn downloader(&self) -> &SkillDownloader {
        &self.downloader
    }

    pub fn skill_count(&self) -> usize {
        self.registry.count()
    }

    pub fn list_skills(&self) -> Vec<String> {
        self.registry.list()
    }

    /// Find skills that match a task.
    pub fn find_for_task(&self, task: &str, ctx: &SkillContext) -> Vec<&Box<dyn SkillExecutor>> {
        self.registry.find_for_task(task, ctx)
    }

    /// Install a skill from a URL.
    pub async fn install_skill(&self, url: &str) -> Result<SkillDef, Box<dyn std::error::Error + Send + Sync>> {
        self.downloader.download(url).await
    }

    /// List locally installed skills.
    pub fn list_local_skills(&self) -> Vec<std::path::PathBuf> {
        self.downloader.list_local()
    }
}

impl Default for SkillManager {
    fn default() -> Self {
        Self::new(std::path::PathBuf::from("./skills"))
    }
}

/// Execute a list of skills against a target for a given task.
pub async fn execute_skills_for_task(
    manager: &SkillManager,
    task: &str,
    target: &str,
) -> Vec<SkillResult> {
    let ctx = SkillContext::new(target.to_string(), task.to_string());

    let matching = manager.find_for_task(task, &ctx);
    let mut results = Vec::new();

    for skill in matching {
        let mut params = HashMap::new();
        params.insert("target".to_string(), target.to_string());
        let fut: BoxFuture<'_, SkillResult> = skill.execute(&params, &ctx);
        let result = fut.await;
        results.push(result);
    }

    results
}
