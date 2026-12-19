mod models;
mod output;
mod rules;
mod scanner;
mod tls;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

use crate::models::Severity;
use crate::output::{render_mappings_table, render_sarif, render_table};
use crate::rules::all_mappings;
use crate::scanner::scan_path;

#[derive(Debug, Parser)]
#[command(
    name = "qsaudit",
    version,
    about = "Quantum-Safe Code Auditor — detect RSA/ECC/DH usage and map to NIST PQC standards"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Sarif,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a Rust repository or file for quantum-vulnerable cryptography
    Scan {
        /// Path to the codebase directory or file
        path: PathBuf,

        /// Output format (table, json, sarif)
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,

        /// Optional output file path
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Project slug used when uploading to the Spring Boot API
        #[arg(long, default_value = "local-rust-project")]
        project: String,

        /// Optional Spring Boot API base URL (e.g. http://localhost:8080)
        #[arg(long)]
        api_url: Option<String>,

        /// Exit with non-zero code if findings at or above this severity exist
        #[arg(long, value_enum)]
        fail_on: Option<Severity>,
    },

    /// Display built-in NIST PQC migration mappings (FIPS 203 / 204 / 205)
    Mappings,

    /// Ask the LLM service to analyze a specific line in a Rust file
    Analyze {
        /// Path to the Rust source file
        file: PathBuf,

        /// 1-based line number of the finding
        #[arg(long)]
        line: usize,

        /// Algorithm label (e.g. RSA, ECDSA, ECDH)
        #[arg(long, default_value = "RSA")]
        algorithm: String,

        /// Question for the LLM advisor
        #[arg(long)]
        question: Option<String>,

        /// LLM service base URL
        #[arg(long, default_value = "http://127.0.0.1:8000")]
        llm_url: String,
    },

    /// Probe a live TLS endpoint via the Spring Boot runtime TLS inspector
    TlsProbe {
        /// Hostname or domain to probe (e.g. github.com)
        host: String,

        /// TCP port (default 443)
        #[arg(long, default_value_t = 443)]
        port: u16,

        /// Project slug
        #[arg(long, default_value = "default")]
        project: String,

        /// Spring Boot API base URL
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        api_url: String,
    },

    /// Inspect a Kubernetes Ingress / Gateway YAML manifest for TLS & PQC readiness
    TlsK8s {
        /// Path to the Kubernetes YAML file
        file: PathBuf,

        /// Project slug
        #[arg(long, default_value = "default")]
        project: String,

        /// Optional Spring Boot API base URL to persist & inspect remotely
        #[arg(long)]
        api_url: Option<String>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Mappings => {
            print!("{}", render_mappings_table(&all_mappings()));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scan {
            path,
            format,
            output,
            project,
            api_url,
            fail_on,
        } => {
            let report = scan_path(&path, &project, &project)?;

            let rendered = match format {
                OutputFormat::Table => render_table(&report),
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Sarif => serde_json::to_string_pretty(&render_sarif(&report))?,
            };

            if let Some(out_path) = output {
                fs::write(&out_path, &rendered)
                    .with_context(|| format!("Failed to write report to {}", out_path.display()))?;
                println!("Report written to {}", out_path.display());
            } else {
                println!("{rendered}");
            }

            if let Some(base_url) = api_url {
                let endpoint = format!("{}/api/v1/scans", base_url.trim_end_matches('/'));
                let resp = ureq::post(&endpoint)
                    .send_json(serde_json::to_value(&report)?)
                    .with_context(|| format!("Failed to submit scan to {endpoint}"))?;
                let body: serde_json::Value = resp.into_json()?;
                eprintln!("Uploaded scan to API: {body}");
            }

            if let Some(threshold) = fail_on {
                if report.findings.iter().any(|f| f.severity >= threshold) {
                    return Ok(ExitCode::from(1));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Analyze {
            file,
            line,
            algorithm,
            question,
            llm_url,
        } => {
            let content = fs::read_to_string(&file)
                .with_context(|| format!("Failed to read {}", file.display()))?;
            let lines: Vec<&str> = content.lines().collect();
            let idx = line.saturating_sub(1);
            let snippet = lines.get(idx).copied().unwrap_or("").trim().to_string();
            let start = idx.saturating_sub(5);
            let end = (idx + 6).min(lines.len());
            let context = lines[start..end].join("\n");

            let endpoint = format!("{}/api/v1/analyze", llm_url.trim_end_matches('/'));
            let payload = json!({
                "ruleId": "QS-CLI-QUERY",
                "algorithm": algorithm,
                "category": "Cryptography",
                "severity": "HIGH",
                "filePath": file.display().to_string(),
                "startLine": line,
                "codeSnippet": snippet,
                "surroundingContext": context,
                "question": question,
            });

            let resp = ureq::post(&endpoint)
                .send_json(payload)
                .with_context(|| format!("Failed to reach LLM service at {endpoint}"))?;
            let body: serde_json::Value = resp.into_json()?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::TlsProbe {
            host,
            port,
            project,
            api_url,
        } => {
            let endpoint = format!("{}/api/v1/tls/probe", api_url.trim_end_matches('/'));
            let resp = ureq::post(&endpoint)
                .send_json(json!({
                    "host": host,
                    "port": port,
                    "projectSlug": project,
                }))
                .with_context(|| format!("Failed to probe TLS via {endpoint}"))?;
            let body: serde_json::Value = resp.into_json()?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::TlsK8s {
            file,
            project,
            api_url,
        } => {
            let yaml_content = fs::read_to_string(&file)
                .with_context(|| format!("Failed to read {}", file.display()))?;
            if let Some(base_url) = api_url {
                let endpoint = format!("{}/api/v1/tls/inspect-k8s", base_url.trim_end_matches('/'));
                let resp = ureq::post(&endpoint)
                    .send_json(json!({
                        "yamlContent": yaml_content,
                        "name": file.file_name().and_then(|n| n.to_str()).unwrap_or("ingress.yaml"),
                        "projectSlug": project,
                    }))
                    .with_context(|| format!("Failed to inspect K8s manifest via {endpoint}"))?;
                let body: serde_json::Value = resp.into_json()?;
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                let findings = tls::inspect_k8s_yaml_local(&yaml_content);
                println!("{}", serde_json::to_string_pretty(&findings)?);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
