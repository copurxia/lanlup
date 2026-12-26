use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    /// Optional repository-wide wasm size cap (plugins may override per entry).
    #[serde(default)]
    pub default_max_size_bytes: Option<u64>,
    #[serde(default, rename = "plugin")]
    pub plugins: Vec<Plugin>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
    pub name: String,
    pub dir: String,
    pub package: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub max_size_bytes: Option<u64>,
}

pub fn load(root: &Path) -> Result<Manifest> {
    let path = root.join("plugins.toml");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let manifest: Manifest =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if manifest.schema != 1 {
        bail!(
            "{}: unsupported schema {}, expected 1",
            path.display(),
            manifest.schema
        );
    }
    Ok(manifest)
}

/// Validate that plugins.toml matches the repository layout:
/// every entry points at a real crate whose [package].name matches,
/// and every top-level *-rs crate directory is listed exactly once.
pub fn check(root: &Path, manifest: &Manifest) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();
    let mut names = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    let mut packages = BTreeSet::new();

    for plugin in &manifest.plugins {
        if !names.insert(plugin.name.clone()) {
            errors.push(format!("duplicate plugin name: {}", plugin.name));
        }
        if !dirs.insert(plugin.dir.clone()) {
            errors.push(format!("duplicate plugin dir: {}", plugin.dir));
        }
        if !packages.insert(plugin.package.clone()) {
            errors.push(format!("duplicate package name: {}", plugin.package));
        }

        let dir = root.join(&plugin.dir);
        if !dir.is_dir() {
            errors.push(format!(
                "{}: directory not found: {}",
                plugin.name,
                dir.display()
            ));
            continue;
        }
        let cargo_toml = dir.join("Cargo.toml");
        if !cargo_toml.is_file() {
            errors.push(format!("{}: missing {}", plugin.name, cargo_toml.display()));
            continue;
        }
        match read_cargo_meta(&cargo_toml) {
            Ok((package_name, is_cdylib)) => {
                if package_name != plugin.package {
                    errors.push(format!(
                        "{}: package mismatch (plugins.toml={}, Cargo.toml={})",
                        plugin.name, plugin.package, package_name
                    ));
                }
                if !is_cdylib {
                    eprintln!(
                        "warning: {} does not declare [lib] crate-type = [\"cdylib\"]",
                        plugin.name
                    );
                }
            }
            Err(err) => errors.push(format!("{}: {err:#}", plugin.name)),
        }
    }

    let on_disk = crate_dirs(root);
    for name in on_disk.difference(&dirs) {
        errors.push(format!(
            "crate directory not listed in plugins.toml: {name}"
        ));
    }
    for name in dirs.difference(&on_disk) {
        errors.push(format!("plugins.toml dir has no crate directory: {name}"));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        for error in &errors {
            eprintln!("  - {error}");
        }
        bail!("plugins.toml check failed with {} error(s)", errors.len())
    }
}

fn read_cargo_meta(path: &Path) -> Result<(String, bool)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let value: toml::Value =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let package_name = value
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(|name| name.as_str())
        .map(str::to_owned)
        .with_context(|| format!("missing [package].name in {}", path.display()))?;
    let is_cdylib = value
        .get("lib")
        .and_then(|lib| lib.get("crate-type"))
        .and_then(|crate_type| crate_type.as_array())
        .map(|kinds| kinds.iter().any(|kind| kind.as_str() == Some("cdylib")))
        .unwrap_or(false);
    Ok((package_name, is_cdylib))
}

fn crate_dirs(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join("Cargo.toml").is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            if name.ends_with("-rs") {
                out.insert(name.to_string());
            }
        }
    }
    out
}

/// Select plugins for a build/check command.
pub fn select<'a>(
    manifest: &'a Manifest,
    root: &Path,
    names: &[String],
    all: bool,
    changed: bool,
    base: &str,
) -> Result<Vec<&'a Plugin>> {
    if !names.is_empty() {
        let mut selected = Vec::with_capacity(names.len());
        for name in names {
            let plugin = manifest
                .plugins
                .iter()
                .find(|plugin| &plugin.name == name)
                .with_context(|| format!("unknown plugin: {name} (see `xtask list`)"))?;
            selected.push(plugin);
        }
        return Ok(selected);
    }
    if all {
        return Ok(manifest.plugins.iter().collect());
    }
    if changed {
        let affected = affected(root, manifest, base)?;
        return Ok(manifest
            .plugins
            .iter()
            .filter(|plugin| affected.contains(&plugin.name))
            .collect());
    }
    bail!("no selection: pass --plugin <name> (repeatable), --all, or --changed")
}

/// Paths under these prefixes invalidate every plugin.
const SHARED_PREFIXES: &[&str] = &[
    "plugins.toml",
    "xtask/",
    "ci/",
    "contracts/",
    ".github/workflows/",
    ".gitea/workflows/",
    "scripts/",
];

pub fn affected(root: &Path, manifest: &Manifest, base: &str) -> Result<BTreeSet<String>> {
    let range = format!("{base}...HEAD");
    let output = Command::new("git")
        .args(["diff", "--name-only", "--diff-filter=ACMR", &range])
        .current_dir(root)
        .output()
        .with_context(|| format!("run git diff {range}"))?;
    if !output.status.success() {
        bail!(
            "git diff {range} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let mut selected = BTreeSet::new();
    for line in String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if is_shared_path(line) {
            return Ok(manifest.plugins.iter().map(|p| p.name.clone()).collect());
        }
        for name in plugins_for_path(manifest, line) {
            selected.insert(name.to_string());
        }
    }
    Ok(selected)
}

/// True when a changed path invalidates every plugin (shared tooling / config).
pub(crate) fn is_shared_path(path: &str) -> bool {
    SHARED_PREFIXES
        .iter()
        .any(|prefix| path == *prefix || path.starts_with(prefix))
}

/// Plugin names whose crate directory owns the changed path.
pub(crate) fn plugins_for_path<'a>(manifest: &'a Manifest, path: &str) -> Vec<&'a str> {
    manifest
        .plugins
        .iter()
        .filter(|plugin| {
            path == plugin.dir || path.starts_with(&format!("{}/", plugin.dir))
        })
        .map(|plugin| plugin.name.as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        toml::from_str(
            r#"
schema = 1
default_max_size_bytes = 4194304

[[plugin]]
name = "nfo-rs"
dir = "nfo-rs"
package = "nfo-rs"
kind = "metadata"
"#,
        )
        .expect("parse in-memory manifest")
    }

    #[test]
    fn parses_default_size_cap_and_plugin() {
        let m = manifest();
        assert_eq!(m.schema, 1);
        assert_eq!(m.default_max_size_bytes, Some(4_194_304));
        assert_eq!(m.plugins.len(), 1);
        assert_eq!(m.plugins[0].kind.as_deref(), Some("metadata"));
        assert_eq!(m.plugins[0].max_size_bytes, None);
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = toml::from_str::<Manifest>("schema = 1\nnope = true\n").unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn classifies_shared_paths() {
        assert!(is_shared_path("plugins.toml"));
        assert!(is_shared_path("xtask/src/main.rs"));
        assert!(is_shared_path(".github/workflows/tooling.yml"));
        assert!(is_shared_path("contracts/README.md"));
        assert!(is_shared_path("scripts/plugin-contract.js"));
        assert!(!is_shared_path("nfo-rs/src/lib.rs"));
        assert!(!is_shared_path("helloworld-rs2/src/lib.rs"));
    }

    #[test]
    fn maps_changed_paths_to_owning_plugins() {
        let m = manifest();
        assert_eq!(plugins_for_path(&m, "nfo-rs/src/lib.rs"), vec!["nfo-rs"]);
        assert_eq!(plugins_for_path(&m, "nfo-rs"), vec!["nfo-rs"]);
        assert!(plugins_for_path(&m, "nfo-rs-old/src/lib.rs").is_empty());
        assert!(plugins_for_path(&m, "README.md").is_empty());
    }
}
