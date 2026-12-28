//! Regenerate the graphical + markdown reports from an existing findings.json.
//!
//! Usage: cargo run --release --example regen_report -- <findings.json> [out_dir]
//!
//! Useful for iterating on report layout without re-running a scan.

use anyhow::{Context, Result};
use night_crawler::types::ReconResults;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let json_path = args
        .next()
        .context("usage: regen_report <findings.json> [out_dir]")?;
    let out_dir = args.next().unwrap_or_else(|| ".".to_string());

    let raw =
        std::fs::read_to_string(&json_path).with_context(|| format!("reading {json_path}"))?;
    let results: ReconResults = serde_json::from_str(&raw)
        .with_context(|| format!("parsing {json_path} as ReconResults"))?;

    let out = std::path::Path::new(&out_dir);
    std::fs::create_dir_all(out)?;

    let html = out.join("report.html");
    std::fs::write(&html, night_crawler::report_html::build_html(&results))?;
    println!("wrote {}", html.display());

    let md = out.join("report.md");
    std::fs::write(&md, night_crawler::report::build_markdown(&results, ""))?;
    println!("wrote {}", md.display());

    Ok(())
}
