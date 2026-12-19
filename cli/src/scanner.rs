use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use tree_sitter::{Node, Parser};
use walkdir::{DirEntry, WalkDir};

use crate::models::{Finding, PqcDetection, ScanReport, Severity};
use crate::risk::assess_risk;
use crate::rules::{CARGO_CRATE_RULES, CARGO_PQC_CRATES, PQC_APPROVED_RULES, RUST_CRYPTO_RULES};

const IGNORED_DIRS: &[&str] = &["target", ".git", "node_modules", ".idea", ".vscode"];
pub const MAX_FILE_SIZE_BYTES: u64 = 5 * 1024 * 1024;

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

fn is_test_path(file_path: &str) -> bool {
    let lower = file_path.to_lowercase();
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/benches/")
        || lower.starts_with("benches/")
        || lower.contains("/examples/")
        || lower.starts_with("examples/")
        || lower.contains("/fixtures/")
        || lower.ends_with("_test.rs")
}

fn has_test_attribute(node: Node, source: &str) -> bool {
    let mut current = Some(node);
    while let Some(n) = current {
        let mut sibling = n.prev_sibling();
        while let Some(sib) = sibling {
            if sib.kind() == "attribute_item" {
                if let Ok(attr) = sib.utf8_text(source.as_bytes()) {
                    if attr.contains("#[test]") || attr.contains("cfg(test)") {
                        return true;
                    }
                }
                sibling = sib.prev_sibling();
            } else {
                break;
            }
        }
        current = n.parent();
    }
    false
}

pub fn scan_path(target: &Path, project_slug: &str, project_name: &str) -> Result<ScanReport> {
    if !target.exists() {
        bail!("Target path does not exist: {}", target.display());
    }

    let start = Instant::now();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut findings = Vec::new();
    let mut pqc_detections = Vec::new();

    let mut parser = Parser::new();
    let language = tree_sitter_rust::LANGUAGE.into();
    parser
        .set_language(&language)
        .context("Failed to initialize tree-sitter-rust grammar")?;

    let walker = WalkDir::new(target)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_ignored(e));

    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let is_rs = path.extension().and_then(|e| e.to_str()) == Some("rs");
        let is_cargo = path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml");
        if !is_rs && !is_cargo {
            continue;
        }

        if let Ok(meta) = entry.metadata() {
            if meta.len() > MAX_FILE_SIZE_BYTES {
                files_skipped += 1;
                continue;
            }
        }

        let display_path = normalize_path(target, path);
        if is_rs {
            let source = fs::read_to_string(path)
                .with_context(|| format!("Failed to read Rust file: {}", path.display()))?;
            files_scanned += 1;
            scan_rust_source_with_pqc(
                &mut parser,
                &source,
                &display_path,
                &mut findings,
                &mut pqc_detections,
            );
        } else {
            let source = fs::read_to_string(path)
                .with_context(|| format!("Failed to read Cargo.toml: {}", path.display()))?;
            files_scanned += 1;
            scan_cargo_manifest_with_pqc(&source, &display_path, &mut findings, &mut pqc_detections);
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });

    let risk_assessment = assess_risk(&findings, &pqc_detections);

    Ok(ScanReport {
        project_slug: project_slug.to_string(),
        project_name: project_name.to_string(),
        target_path: target.display().to_string(),
        commit_sha: None,
        branch: None,
        scanner_version: env!("CARGO_PKG_VERSION").to_string(),
        files_scanned,
        files_skipped,
        duration_ms: start.elapsed().as_millis() as u64,
        findings,
        pqc_detections,
        risk_assessment,
    })
}

pub fn scan_rust_source(
    parser: &mut Parser,
    source: &str,
    file_path: &str,
    findings: &mut Vec<Finding>,
) {
    let mut pqc = Vec::new();
    scan_rust_source_with_pqc(parser, source, file_path, findings, &mut pqc);
}

pub fn scan_rust_source_with_pqc(
    parser: &mut Parser,
    source: &str,
    file_path: &str,
    findings: &mut Vec<Finding>,
    pqc_detections: &mut Vec<PqcDetection>,
) {
    let Some(tree) = parser.parse(source, None) else {
        return;
    };

    let lines: Vec<&str> = source.lines().collect();
    let path_is_test = is_test_path(file_path);
    let mut seen_findings: HashSet<(usize, &'static str)> = HashSet::new();
    let mut seen_pqc: HashSet<(usize, &'static str)> = HashSet::new();
    let mut file_findings: Vec<Finding> = Vec::new();
    let mut file_has_ml_kem = false;

    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = node.kind();

        // Skip comments and string literals to eliminate non-code false positives.
        if matches!(
            kind,
            "line_comment" | "block_comment" | "string_literal" | "raw_string_literal"
        ) {
            continue;
        }

        if AST_INSPECTED_KINDS.contains(&kind) {
            if let Ok(node_text) = node.utf8_text(source.as_bytes()) {
                let start_line = node.start_position().row + 1;
                let end_line = node.end_position().row + 1;
                let snippet = lines
                    .get(start_line.saturating_sub(1))
                    .copied()
                    .unwrap_or("")
                    .trim()
                    .to_string();

                for pqc_rule in PQC_APPROVED_RULES {
                    if pqc_rule.patterns.iter().any(|p| node_text.contains(p))
                        && seen_pqc.insert((start_line, pqc_rule.algorithm))
                    {
                        if pqc_rule.algorithm == "ML-KEM" {
                            file_has_ml_kem = true;
                        }
                        pqc_detections.push(PqcDetection {
                            algorithm: pqc_rule.algorithm.to_string(),
                            nist_standard: pqc_rule.nist_standard.to_string(),
                            file_path: file_path.to_string(),
                            start_line,
                            code_snippet: snippet.clone(),
                        });
                    }
                }

                for rule in RUST_CRYPTO_RULES {
                    if rule.patterns.iter().any(|p| node_text.contains(p))
                        && seen_findings.insert((start_line, rule.rule_id))
                    {
                        let in_test = path_is_test || has_test_attribute(node, source);
                        file_findings.push(Finding {
                            rule_id: rule.rule_id.to_string(),
                            algorithm: rule.algorithm.to_string(),
                            category: rule.category.to_string(),
                            severity: rule.severity,
                            confidence: rule.confidence,
                            file_path: file_path.to_string(),
                            start_line,
                            end_line,
                            code_snippet: snippet.clone(),
                            ast_node_kind: kind.to_string(),
                            suggested_replacement: rule.suggested_replacement.to_string(),
                            nist_standard: rule.nist_standard.to_string(),
                            rust_crate_suggestion: rule.rust_crate_suggestion.to_string(),
                            quantum_threat: rule.quantum_threat,
                            hndl_exposed: rule.hndl_exposed,
                            in_test_context: in_test,
                            hybrid_pqc_detected: false,
                        });
                    }
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }

    if file_has_ml_kem {
        for f in &mut file_findings {
            if f.algorithm == "ECDH" {
                f.hybrid_pqc_detected = true;
                f.severity = Severity::Medium;
                f.suggested_replacement = format!(
                    "{} (hybrid ML-KEM detected in same file; verify combined KDF)",
                    f.suggested_replacement
                );
            }
        }
    }

    findings.extend(file_findings);
}

pub fn scan_cargo_manifest(source: &str, file_path: &str, findings: &mut Vec<Finding>) {
    let mut pqc = Vec::new();
    scan_cargo_manifest_with_pqc(source, file_path, findings, &mut pqc);
}

pub fn scan_cargo_manifest_with_pqc(
    source: &str,
    file_path: &str,
    findings: &mut Vec<Finding>,
    pqc_detections: &mut Vec<PqcDetection>,
) {
    let mut in_deps = false;
    let mut in_dev_deps = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_deps = line.contains("dependencies");
            in_dev_deps = line.contains("dev-dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }

        let key = line.split(['=', '.']).next().map(str::trim).unwrap_or("");

        for &(crate_name, algo, nist) in CARGO_PQC_CRATES {
            if key == crate_name {
                pqc_detections.push(PqcDetection {
                    algorithm: algo.to_string(),
                    nist_standard: nist.to_string(),
                    file_path: file_path.to_string(),
                    start_line: idx + 1,
                    code_snippet: line.to_string(),
                });
            }
        }

        for &(crate_name, algo, severity, threat, hndl, nist, replacement, crate_hint) in
            CARGO_CRATE_RULES
        {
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
                    quantum_threat: threat,
                    hndl_exposed: hndl,
                    in_test_context: in_dev_deps,
                    hybrid_pqc_detected: false,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_parser() -> Parser {
        let mut parser = Parser::new();
        let language = tree_sitter_rust::LANGUAGE.into();
        parser.set_language(&language).expect("load rust grammar");
        parser
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("qsaudit_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_rsa_ecdsa_ecdh_and_weak_hashes() {
        let code = r#"
use rsa::{RsaPrivateKey, Pkcs1v15Encrypt};
use p256::ecdsa::SigningKey;
use x25519_dalek::EphemeralSecret;
use md5::Md5;
use sha1::Sha1;

fn setup() {
    let _k = RsaPrivateKey::new(&mut rng, 2048);
    let _s = EphemeralSecret::random_from_rng(rng);
    let _h1 = md5::compute(b"abc");
    let _h2 = Sha1::new();
}
"#;
        let mut parser = test_parser();
        let mut findings = Vec::new();
        scan_rust_source(&mut parser, code, "src/crypto.rs", &mut findings);

        assert!(findings.iter().any(|f| f.algorithm == "RSA"));
        assert!(findings.iter().any(|f| f.algorithm == "ECDSA"));
        assert!(findings.iter().any(|f| f.algorithm == "ECDH"));
        assert!(findings.iter().any(|f| f.algorithm == "MD5"));
        assert!(findings.iter().any(|f| f.algorithm == "SHA-1"));
    }

    #[test]
    fn recognizes_post_quantum_algorithms_and_hybrid_ecdh() {
        let code = r#"
use ml_kem::{KemCore, MlKem768};
use ml_dsa::MlDsa65;
use fips205::slh_dsa_sha2_128s;
use x25519_dalek::EphemeralSecret;

fn hybrid_handshake() {
    let (_dk, _ek) = MlKem768::generate(&mut rng);
    let _s = EphemeralSecret::random_from_rng(rng);
}
"#;
        let mut parser = test_parser();
        let mut findings = Vec::new();
        let mut pqc = Vec::new();
        scan_rust_source_with_pqc(&mut parser, code, "src/pqc.rs", &mut findings, &mut pqc);

        assert!(pqc.iter().any(|p| p.algorithm == "ML-KEM"));
        assert!(pqc.iter().any(|p| p.algorithm == "ML-DSA"));
        assert!(pqc.iter().any(|p| p.algorithm == "SLH-DSA"));
        let ecdh = findings.iter().find(|f| f.algorithm == "ECDH").unwrap();
        assert!(ecdh.hybrid_pqc_detected);
        assert_eq!(ecdh.severity, Severity::Medium);
    }

    #[test]
    fn ignores_comments_and_strings_and_marks_test_attributes() {
        let code = r#"
fn safe_fn() {
    // RsaPrivateKey, md5::compute, and EphemeralSecret are in comments
    let msg = "use rsa::RsaPrivateKey";
    println!("{}", msg);
}

#[test]
fn test_legacy_hash() {
    let _d = md5::compute(b"test");
}
"#;
        let mut parser = test_parser();
        let mut findings = Vec::new();
        scan_rust_source(&mut parser, code, "src/safe.rs", &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].algorithm, "MD5");
        assert!(findings[0].in_test_context);
    }

    #[test]
    fn detects_vulnerable_and_pqc_cargo_dependencies() {
        let cargo = r#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
rsa = "0.9"
md-5 = "0.10"
ml-kem = "0.2"
serde = "1.0"
"#;
        let mut findings = Vec::new();
        let mut pqc = Vec::new();
        scan_cargo_manifest_with_pqc(cargo, "Cargo.toml", &mut findings, &mut pqc);
        assert_eq!(findings.len(), 2);
        assert_eq!(pqc.len(), 1);
        assert_eq!(pqc[0].algorithm, "ML-KEM");
    }

    #[test]
    fn rejects_missing_path_and_handles_empty_and_large_files() {
        let missing = Path::new("./definitely_does_not_exist_12345");
        assert!(scan_path(missing, "test", "test").is_err());

        let empty_dir = temp_dir("empty");
        let empty_report = scan_path(&empty_dir, "empty", "Empty").unwrap();
        assert_eq!(empty_report.files_scanned, 0);
        assert!(empty_report.findings.is_empty());
        assert_eq!(empty_report.risk_assessment.quantum_readiness_score, 100.0);
        let _ = fs::remove_dir_all(&empty_dir);

        let large_dir = temp_dir("large");
        let mut large_code = String::with_capacity(120_000);
        large_code.push_str("use rsa::RsaPrivateKey;\n");
        for i in 0..3000 {
            large_code.push_str(&format!("fn helper_{i}() {{ let x = {i}; }}\n"));
        }
        fs::write(large_dir.join("big.rs"), large_code).unwrap();
        let report = scan_path(&large_dir, "large", "Large").unwrap();
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.files_skipped, 0);
        assert!(report.findings.iter().any(|f| f.algorithm == "RSA"));
        let _ = fs::remove_dir_all(&large_dir);
    }
}
