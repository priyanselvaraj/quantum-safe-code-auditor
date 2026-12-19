use serde_json::json;

use crate::models::{PqcMapping, ScanReport, Severity};

pub fn render_table(report: &ScanReport) -> String {
    let mut out = String::new();
    let crit = count_severity(report, Severity::Critical);
    let high = count_severity(report, Severity::High);
    let med = count_severity(report, Severity::Medium);
    let low = count_severity(report, Severity::Low);
    let risk = &report.risk_assessment;

    out.push_str("=== Quantum-Safe Code Auditor (qsaudit) ===\n");
    out.push_str(&format!(
        "Project: {} ({}) | Files Scanned: {} (Skipped: {}) | Duration: {} ms\n",
        report.project_name,
        report.project_slug,
        report.files_scanned,
        report.files_skipped,
        report.duration_ms
    ));
    out.push_str(&format!(
        "Quantum Readiness Score: {:.2}/100 | Priority: {:?}\n",
        risk.quantum_readiness_score, risk.migration_priority
    ));
    out.push_str(&format!(
        "Threat Profile: Shor={} | Grover/Weak={} | HNDL={} | Approved PQC Detections={}\n",
        risk.shor_vulnerable_count,
        risk.grover_or_weak_count,
        risk.hndl_exposed_count,
        risk.pqc_adopted_count
    ));
    out.push_str(&format!(
        "Findings: {} total (CRITICAL: {}, HIGH: {}, MEDIUM: {}, LOW: {})\n\n",
        report.findings.len(),
        crit,
        high,
        med,
        low
    ));

    if !report.pqc_detections.is_empty() {
        out.push_str("Approved NIST PQC Usage Detected:\n");
        for p in &report.pqc_detections {
            out.push_str(&format!(
                "  + {} ({}) at {}:{}\n",
                p.algorithm, p.nist_standard, p.file_path, p.start_line
            ));
        }
        out.push('\n');
    }

    if report.findings.is_empty() {
        out.push_str("No quantum-vulnerable cryptography detected.\n");
        return out;
    }

    for (idx, f) in report.findings.iter().enumerate() {
        let mut flags = Vec::new();
        if f.hndl_exposed && !f.hybrid_pqc_detected {
            flags.push("HNDL");
        }
        if f.hybrid_pqc_detected {
            flags.push("HYBRID-PQC");
        }
        if f.in_test_context {
            flags.push("TEST-CTX");
        }
        let flag_suffix = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };

        out.push_str(&format!(
            "[{}] {} {} ({}:{}) [{}] (confidence: {:.0}%){}\n",
            idx + 1,
            f.severity.as_str(),
            f.rule_id,
            f.file_path,
            f.start_line,
            f.algorithm,
            f.confidence * 100.0,
            flag_suffix
        ));
        out.push_str(&format!("    Code:    {}\n", f.code_snippet));
        out.push_str(&format!("    Threat:  {}\n", f.quantum_threat.label()));
        out.push_str(&format!("    NIST:    {}\n", f.nist_standard));
        out.push_str(&format!(
            "    Migrate: {} (crates: {})\n\n",
            f.suggested_replacement, f.rust_crate_suggestion
        ));
    }

    out
}

pub fn render_sarif(report: &ScanReport) -> serde_json::Value {
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!(
                        "{} detected ({}). Migrate to {} ({}). Suggested Rust crates: {}",
                        f.algorithm,
                        f.quantum_threat.label(),
                        f.suggested_replacement,
                        f.nist_standard,
                        f.rust_crate_suggestion
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file_path },
                        "region": { "startLine": f.start_line, "endLine": f.end_line }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "qsaudit",
                    "version": report.scanner_version,
                    "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography"
                }
            },
            "results": results
        }]
    })
}

pub fn render_mappings_table(mappings: &[PqcMapping]) -> String {
    let mut out = String::from("RULE       | ALGORITHM | SEVERITY | NIST PQC STANDARD                         | REPLACEMENT\n");
    out.push_str("-----------+-----------+----------+-------------------------------------------+-------------------------------------\n");
    for m in mappings {
        out.push_str(&format!(
            "{:<10} | {:<9} | {:<8} | {:<41} | {}\n",
            m.rule_id,
            m.vulnerable_algorithm,
            m.severity.as_str(),
            m.nist_standard,
            m.recommended_replacement
        ));
    }
    out
}

fn count_severity(report: &ScanReport, sev: Severity) -> usize {
    report.findings.iter().filter(|f| f.severity == sev).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Finding, MigrationPriority, QuantumThreatType, RiskAssessment};

    fn sample_report() -> ScanReport {
        ScanReport {
            project_slug: "demo".to_string(),
            project_name: "Demo".to_string(),
            target_path: ".".to_string(),
            commit_sha: None,
            branch: None,
            scanner_version: "0.1.0".to_string(),
            files_scanned: 1,
            files_skipped: 0,
            duration_ms: 5,
            findings: vec![Finding {
                rule_id: "QS-RS-001".to_string(),
                algorithm: "RSA".to_string(),
                category: "Asymmetric Encryption / KEM".to_string(),
                severity: Severity::Critical,
                confidence: 0.95,
                file_path: "src/lib.rs".to_string(),
                start_line: 3,
                end_line: 3,
                code_snippet: "RsaPrivateKey::new(&mut rng, 2048)".to_string(),
                ast_node_kind: "call_expression".to_string(),
                suggested_replacement: "ML-KEM-768".to_string(),
                nist_standard: "NIST FIPS 203 (ML-KEM)".to_string(),
                rust_crate_suggestion: "ml-kem".to_string(),
                quantum_threat: QuantumThreatType::ShorAsymmetric,
                hndl_exposed: true,
                in_test_context: false,
                hybrid_pqc_detected: false,
            }],
            pqc_detections: vec![],
            risk_assessment: RiskAssessment {
                quantum_readiness_score: 75.0,
                migration_priority: MigrationPriority::P0Immediate,
                shor_vulnerable_count: 1,
                grover_or_weak_count: 0,
                hndl_exposed_count: 1,
                pqc_adopted_count: 0,
                methodology_note: "test".to_string(),
                breakdown: vec![],
            },
        }
    }

    #[test]
    fn renders_table_json_and_sarif_reports() {
        let report = sample_report();
        let table = render_table(&report);
        assert!(table.contains("Quantum Readiness Score: 75.00/100"));
        assert!(table.contains("QS-RS-001"));

        let json_str = serde_json::to_string(&report).unwrap();
        assert!(json_str.contains("\"quantumReadinessScore\":75.0"));

        let sarif = render_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "QS-RS-001");
    }
}
