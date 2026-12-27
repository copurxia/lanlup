use crate::manifest::{Manifest, Plugin};
use crate::wasm;
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Print a static per-plugin quality evidence table:
/// test count, fixture directory, artifact status/size and derived tier.
///
/// Tier definitions (documented in contracts/README.md):
///   bronze = artifact exists and passes static ABI/size checks
///   silver = bronze + at least one unit test
///   gold   = silver + fixture/testdata directory present
/// Runtime contract checks and test execution are enforced by CI.
pub fn run(
    root: &Path,
    manifest: &Manifest,
    plugins: &[&Plugin],
    dist: &Path,
) -> Result<()> {
    let dist = if dist.is_absolute() {
        dist.to_path_buf()
    } else {
        root.join(dist)
    };
    println!(
        "{:<22} {:<9} {:>5} {:<8} {:<9} {:>10}  {}",
        "NAME", "KIND", "TESTS", "FIXTURES", "ARTIFACT", "SIZE", "TIER"
    );
    let mut counts = [0usize; 4]; // none, bronze, silver, gold
    for plugin in plugins {
        let member = root.join(&plugin.dir);
        let (tests, fixtures) = source_evidence(&member);
        let limit = plugin
            .max_size_bytes
            .or(manifest.default_max_size_bytes);
        let wasm_path = artifact_path(&dist, plugin);
        let (artifact, size, tier) = match wasm_path {
            Some(path) => match wasm::check_one(&path, limit) {
                Ok(report) => {
                    let tier = if tests > 0 && fixtures {
                        "gold"
                    } else if tests > 0 {
                        "silver"
                    } else {
                        "bronze"
                    };
                    ("ok", report.size, tier)
                }
                Err(_) => ("fail", 0, "none"),
            },
            None => ("missing", 0, "none"),
        };
        let idx = match tier {
            "gold" => 3,
            "silver" => 2,
            "bronze" => 1,
            _ => 0,
        };
        counts[idx] += 1;
        println!(
            "{:<22} {:<9} {:>5} {:<8} {:<9} {:>10}  {}",
            plugin.name,
            plugin.kind.as_deref().unwrap_or("-"),
            tests,
            if fixtures { "yes" } else { "no" },
            artifact,
            size,
            tier
        );
    }
    println!(
        "\ntier totals: gold={} silver={} bronze={} none={}",
        counts[3], counts[2], counts[1], counts[0]
    );
    Ok(())
}

fn artifact_path(dist: &Path, plugin: &Plugin) -> Option<PathBuf> {
    let hyphen = dist.join(&plugin.name).join(format!("{}.wasm", plugin.name));
    if hyphen.is_file() {
        return Some(hyphen);
    }
    let underscore = dist
        .join(&plugin.name)
        .join(format!("{}.wasm", plugin.name.replace('-', "_")));
    if underscore.is_file() {
        return Some(underscore);
    }
    None
}

/// Count #[test] occurrences in src/**/*.rs and detect fixtures/testdata dirs.
fn source_evidence(member: &Path) -> (usize, bool) {
    let tests = count_tests(&member.join("src"));
    let fixtures = member.join("fixtures").is_dir() || member.join("testdata").is_dir();
    (tests, fixtures)
}

fn count_tests(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += count_tests(&path);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                total += text.matches("#[test]").count();
            }
        }
    }
    total
}
