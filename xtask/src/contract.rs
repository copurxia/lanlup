use crate::manifest::Plugin;
use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;

/// Run the Node-based runtime contract check for each selected plugin artifact.
/// Returns true when every selected plugin passes.
pub fn run(root: &Path, plugins: &[&Plugin], dist: &Path) -> Result<bool> {
    if plugins.is_empty() {
        println!("no plugins selected; nothing to check");
        return Ok(true);
    }
    let node = std::env::var("NODE").unwrap_or_else(|_| "node".to_string());
    let script = root.join("scripts").join("plugin-contract.js");
    if !script.is_file() {
        anyhow::bail!("missing contract checker: {}", script.display());
    }
    let dist = if dist.is_absolute() {
        dist.to_path_buf()
    } else {
        root.join(dist)
    };
    let mut command = Command::new(&node);
    command
        .arg(&script)
        .arg("--plugins-toml")
        .arg(root.join("plugins.toml"))
        .arg("--dist")
        .arg(&dist);
    for plugin in plugins {
        command.arg("--plugin").arg(&plugin.name);
    }
    let status = command
        .current_dir(root)
        .status()
        .with_context(|| format!("run {node} {} (install Node.js 20+)", script.display()))?;
    Ok(status.success())
}
