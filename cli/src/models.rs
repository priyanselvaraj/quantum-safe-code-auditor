use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule_id: String,
    pub algorithm: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: f64,
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub code_snippet: String,
    pub ast_node_kind: String,
    pub suggested_replacement: String,
    pub nist_standard: String,
    pub rust_crate_suggestion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub project_slug: String,
    pub project_name: String,
    pub target_path: String,
    pub commit_sha: Option<String>,
    pub branch: Option<String>,
    pub scanner_version: String,
    pub files_scanned: usize,
    pub duration_ms: u64,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PqcMapping {
    pub rule_id: &'static str,
    pub vulnerable_algorithm: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub nist_standard: &'static str,
    pub recommended_replacement: &'static str,
    pub rust_crate_suggestion: &'static str,
}
