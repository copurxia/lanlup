use crate::manifest::Plugin;
use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;

/// Run host-target unit tests for each selected plugin crate.
/// Returns true when every selected crate passes.
pub fn run(root: &Path, plugins: &[&Plugin]) -> Result<bool> {
    if plugins.is_empty() {
        println!("no plugins selected; nothing to test");
        return Ok(true);
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut failed = Vec::new();
    let mut total_passed = 0usize;

    for plugin in plugins {
        let member = root.join(&plugin.dir);
        if !member.join("Cargo.toml").is_file() {
            eprintln!("❌ {:<22} missing Cargo.toml", plugin.name);
            failed.push(plugin.name.clone());
            continue;
        }
        let output = Command::new(&cargo)
            .args(["test", "--locked"])
            .current_dir(&member)
            .output()
            .with_context(|| format!("run cargo test in {}", member.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let (passed, _failed_count) = parse_test_summary(&stdout);
        if output.status.success() {
            total_passed += passed;
            let suffix = if passed == 0 { " (no unit tests)" } else { "" };
            println!("✅ {:<22} {} passed{suffix}", plugin.name, passed);
        } else {
            failed.push(plugin.name.clone());
            eprintln!("❌ {:<22} cargo test failed", plugin.name);
            for line in tail_lines(&stderr, 25) {
                eprintln!("    {line}");
            }
            for line in tail_lines(&stdout, 25) {
                eprintln!("    {line}");
            }
        }
    }

    println!(
        "\n{} plugin(s) tested, {} test(s) passed, {} plugin(s) failed",
        plugins.len(),
        total_passed,
        failed.len()
    );
    if failed.is_empty() {
        Ok(true)
    } else {
        eprintln!("failed plugins: {}", failed.join(", "));
        Ok(false)
    }
}

fn tail_lines(text: &str, count: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(count);
    lines[start..].to_vec()
}

/// Sum "N passed"/"M failed" counters across all "test result:" lines.
pub(crate) fn parse_test_summary(stdout: &str) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    for line in stdout.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("test result:") else {
            continue;
        };
        for part in rest.split(';') {
            let words: Vec<&str> = part.split_whitespace().collect();
            for pair in words.windows(2) {
                if let Ok(value) = pair[0].parse::<usize>() {
                    match pair[1] {
                        "passed" => passed += value,
                        "failed" => failed += value,
                        _ => {}
                    }
                }
            }
        }
    }
    (passed, failed)
}

#[cfg(test)]
mod tests {
    use super::parse_test_summary;

    #[test]
    fn sums_multiple_test_binaries() {
        let out = "running 2 tests\ntest a ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        assert_eq!(parse_test_summary(out), (2, 0));
    }

    #[test]
    fn reports_failures() {
        let out = "test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out";
        assert_eq!(parse_test_summary(out), (3, 1));
    }
}
