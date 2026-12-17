use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result};
use tree_sitter::Parser;
use walkdir::{DirEntry, WalkDir};

use crate::models::{Finding, ScanReport};
use crate::rules::{CARGO_CRATE_RULES, RUST_CRYPTO_RULES};

const IGNORED_DIRS: &[&str] = &["target", ".git", "node_modules", ".idea", ".vscode"];

const AST_INSPECTED_KINDS: &[&str] = &[
    "use_declaration",
    "scoped_identifier",
    "scoped_type_identifier",
    "type_identifier",
    "call_expression",
    "identifier",
    "macro_invocation",
];

fn is_ignored(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| IGNORED_DIRS.contains(&name))
}

pub fn scan_path(
    target: &Path,
    project_slug: &str,
    project_name: &str,
) -> Result<ScanReport> {
    let start = Instant::now();
    let mut files_scanned = 0usize;
    let mut findings = Vec::new();

    let mut parser = Parser::new();
    let language = tree_sitter_rust::LANGUAGE.into();
    parser
        .set_language(&language)
        .context("Failed to initialize tree-sitter-rust grammar")?;

    let walker = WalkDir::new(target)
        .into_iter()
        .filter_entry(|e| !is_ignored(e));

    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let display_path = normalize_path(target, path);

        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let source = fs::read_to_string(path)
                .with_context(|| format!("Failed to read Rust file: {}", path.display()))?;
            files_scanned += 1;
            scan_rust_source(&mut parser, &source, &display_path, &mut findings);
        } else if path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml") {
            let source = fs::read_to_string(path)
                .with_context(|| format!("Failed to read Cargo.toml: {}", path.display()))?;
            files_scanned += 1;
            scan_cargo_manifest(&source, &display_path, &mut findings);
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });

    Ok(ScanReport {
        project_slug: project_slug.to_string(),
        project_name: project_name.to_string(),
        target_path: target.display().to_string(),
        commit_sha: detect_git_ref("HEAD"),
        branch: None,
        scanner_version: env!("CARGO_PKG_VERSION").to_string(),
        files_scanned,
        duration_ms: start.elapsed().as_millis() as u64,
        findings,
    })
}

pub fn scan_rust_source(
    parser: &mut Parser,
    source: &str,
    file_path: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(tree) = parser.parse(source, None) else {
        return;
    };

    let lines: Vec<&str> = source.lines().collect();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        let kind = node.kind();

        // Skip comments and string literals to reduce false positives.
        if matches!(
            kind,
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }

        if AST_INSPECTED_KINDS.contains(&kind) {
            if let Ok(node_text) = node.utf8_text(source.as_bytes()) {
                for rule in RUST_CRYPTO_RULES {
                    if rule.patterns.iter().any(|p| node_text.contains(p)) {
                        let start_line = node.start_position().row + 1;
                        let end_line = node.end_position().row + 1;
                        if seen.insert((start_line, rule.rule_id)) {
                            let snippet = lines
                                .get(start_line.saturating_sub(1))
                                .copied()
                                .unwrap_or("")
                                .trim()
                                .to_string();

                            findings.push(Finding {
                                rule_id: rule.rule_id.to_string(),
                                algorithm: rule.algorithm.to_string(),
                                category: rule.category.to_string(),
                                severity: rule.severity,
                                confidence: rule.confidence,
                                file_path: file_path.to_string(),
                                start_line,
                                end_line,
                                code_snippet: snippet,
                                ast_node_kind: kind.to_string(),
                                suggested_replacement: rule.suggested_replacement.to_string(),
                                nist_standard: rule.nist_standard.to_string(),
                                rust_crate_suggestion: rule.rust_crate_suggestion.to_string(),
                            });
                        }
                    }
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

pub fn scan_cargo_manifest(source: &str, file_path: &str, findings: &mut Vec<Finding>) {
    let mut in_deps = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_deps = line.contains("dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }

        let key = line
            .split(['=', '.'])
            .next()
            .map(str::trim)
            .unwrap_or("");

        for &(crate_name, algo, severity, nist, replacement, crate_hint) in CARGO_CRATE_RULES {
            if key == crate_name {
                findings.push(Finding {
                    rule_id: "QS-RS-CARGO".to_string(),
                    algorithm: algo.to_string(),
                    category: "Quantum-Vulnerable Dependency".to_string(),
                    severity,
                    confidence: 0.90,
                    file_path: file_path.to_string(),
                    start_line: idx + 1,
                    end_line: idx + 1,
                    code_snippet: line.to_string(),
                    ast_node_kind: "cargo_dependency".to_string(),
                    suggested_replacement: replacement.to_string(),
                    nist_standard: nist.to_string(),
                    rust_crate_suggestion: crate_hint.to_string(),
                });
            }
        }
    }
}

fn normalize_path(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn detect_git_ref(_ref_name: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_parser() -> Parser {
        let mut parser = Parser::new();
        let language = tree_sitter_rust::LANGUAGE.into();
        parser.set_language(&language).expect("load rust grammar");
        parser
    }

    #[test]
    fn detects_rsa_and_ecdh_in_rust_ast() {
        let code = r#"
use rsa::{RsaPrivateKey, Pkcs1v15Encrypt};
use x25519_dalek::EphemeralSecret;

fn setup_keys() {
    // RsaPrivateKey in comment should be ignored
    let _k = RsaPrivateKey::new(&mut rng, 2048);
    let _s = EphemeralSecret::random_from_rng(rng);
}
"#;
        let mut parser = test_parser();
        let mut findings = Vec::new();
        scan_rust_source(&mut parser, code, "src/crypto.rs", &mut findings);

        assert!(findings.iter().any(|f| f.algorithm == "RSA"));
        assert!(findings.iter().any(|f| f.algorithm == "ECDH"));
        assert!(!findings.iter().any(|f| f.start_line == 6));
    }

    #[test]
    fn ignores_comments_and_strings() {
        let code = r#"
fn safe_fn() {
    // RsaPrivateKey and EphemeralSecret are not used here
    let msg = "use rsa::RsaPrivateKey";
    println!("{}", msg);
}
"#;
        let mut parser = test_parser();
        let mut findings = Vec::new();
        scan_rust_source(&mut parser, code, "src/safe.rs", &mut findings);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_vulnerable_cargo_dependencies() {
        let cargo = r#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rsa = "0.9"
ed25519-dalek = "2.1"
serde = "1.0"
"#;
        let mut findings = Vec::new();
        scan_cargo_manifest(cargo, "Cargo.toml", &mut findings);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].algorithm, "RSA");
        assert_eq!(findings[1].algorithm, "Ed25519");
    }
}
