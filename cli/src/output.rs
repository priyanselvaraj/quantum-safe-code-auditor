use serde_json::json;

use crate::models::{PqcMapping, ScanReport, Severity};

pub fn render_table(report: &ScanReport) -> String {
    let mut out = String::new();
    let crit = count_severity(report, Severity::Critical);
    let high = count_severity(report, Severity::High);
    let med = count_severity(report, Severity::Medium);
    let low = count_severity(report, Severity::Low);

    out.push_str("=== Quantum-Safe Code Auditor (qsaudit) ===\n");
    out.push_str(&format!(
        "Project: {} ({}) | Files: {} | Duration: {} ms\n",
        report.project_name, report.project_slug, report.files_scanned, report.duration_ms
    ));
    out.push_str(&format!(
        "Findings: {} total (CRITICAL: {}, HIGH: {}, MEDIUM: {}, LOW: {})\n\n",
        report.findings.len(),
        crit,
        high,
        med,
        low
    ));

    if report.findings.is_empty() {
        out.push_str("No quantum-vulnerable cryptography detected.\n");
        return out;
    }

    for (idx, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "[{}] {} {} ({}:{}) [{}]\n",
            idx + 1,
            f.severity.as_str(),
            f.rule_id,
            f.file_path,
            f.start_line,
            f.algorithm
        ));
        out.push_str(&format!("    Code:    {}\n", f.code_snippet));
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
                        "Quantum-vulnerable {} detected. Migrate to {} ({}). Suggested Rust crates: {}",
                        f.algorithm, f.suggested_replacement, f.nist_standard, f.rust_crate_suggestion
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
