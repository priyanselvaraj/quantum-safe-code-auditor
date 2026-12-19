use crate::models::{
    Finding, MigrationPriority, PqcDetection, QuantumThreatType, RiskAssessment, RiskBreakdownItem,
    Severity,
};

pub fn assess_risk(findings: &[Finding], pqc_detections: &[PqcDetection]) -> RiskAssessment {
    let mut total_penalty = 0.0_f64;
    let mut shor_count = 0usize;
    let mut grover_count = 0usize;
    let mut hndl_count = 0usize;
    let mut breakdown = Vec::with_capacity(findings.len());

    for f in findings {
        match f.quantum_threat {
            QuantumThreatType::ShorAsymmetric => shor_count += 1,
            QuantumThreatType::GroverOrWeakHash | QuantumThreatType::BrokenClassicalCipher => {
                grover_count += 1
            }
        }
        if f.hndl_exposed && !f.hybrid_pqc_detected {
            hndl_count += 1;
        }

        let base = match f.severity {
            Severity::Critical => 20.0,
            Severity::High => 10.0,
            Severity::Medium => 5.0,
            Severity::Low => 2.0,
        };

        let mut multiplier = 1.0_f64;
        let mut factors = Vec::new();

        if f.hndl_exposed && !f.hybrid_pqc_detected {
            multiplier *= 1.25;
            factors.push("HNDL exposure (1.25x)");
        }
        if has_weak_key_size(&f.code_snippet) {
            multiplier *= 1.30;
            factors.push("Weak key size <2048 bits (1.30x)");
        }
        if f.hybrid_pqc_detected {
            multiplier *= 0.50;
            factors.push("Hybrid PQC present (0.50x)");
        }
        if f.in_test_context {
            multiplier *= 0.25;
            factors.push("Test context (0.25x)");
        }

        let penalty = ((base * multiplier) * 100.0).round() / 100.0;
        total_penalty += penalty;

        let priority = if f.in_test_context {
            MigrationPriority::P3Monitor
        } else if (f.severity == Severity::Critical && f.hndl_exposed && !f.hybrid_pqc_detected)
            || has_weak_key_size(&f.code_snippet)
        {
            MigrationPriority::P0Immediate
        } else if f.severity >= Severity::High {
            MigrationPriority::P1High
        } else {
            MigrationPriority::P2Planned
        };

        let rationale = if factors.is_empty() {
            format!("{} ({})", f.quantum_threat.label(), f.severity.as_str())
        } else {
            format!(
                "{}; modifiers: {}",
                f.quantum_threat.label(),
                factors.join(", ")
            )
        };

        breakdown.push(RiskBreakdownItem {
            rule_id: f.rule_id.clone(),
            algorithm: f.algorithm.clone(),
            quantum_threat: f.quantum_threat,
            hndl_exposed: f.hndl_exposed,
            in_test_context: f.in_test_context,
            penalty,
            priority,
            rationale,
        });
    }

    let pqc_adopted_count = pqc_detections.len();
    let pqc_bonus = if hndl_count == 0 && pqc_adopted_count > 0 {
        (pqc_adopted_count as f64 * 2.0).min(10.0)
    } else {
        0.0
    };

    let raw_score = (100.0 - total_penalty + pqc_bonus).clamp(0.0, 100.0);
    let score = (raw_score * 100.0).round() / 100.0;

    let migration_priority = if breakdown
        .iter()
        .any(|b| b.priority == MigrationPriority::P0Immediate)
    {
        MigrationPriority::P0Immediate
    } else if breakdown
        .iter()
        .any(|b| b.priority == MigrationPriority::P1High)
    {
        MigrationPriority::P1High
    } else if !breakdown.is_empty() {
        MigrationPriority::P2Planned
    } else {
        MigrationPriority::P3Monitor
    };

    RiskAssessment {
        quantum_readiness_score: score,
        migration_priority,
        shor_vulnerable_count: shor_count,
        grover_or_weak_count: grover_count,
        hndl_exposed_count: hndl_count,
        pqc_adopted_count,
        methodology_note: "Deterministic static heuristic scoring Shor asymmetric breaks, Grover/collision weaknesses, HNDL key-exchange exposure, weak key sizes (<2048), hybrid PQC mitigation, and test-context weighting.".to_string(),
        breakdown,
    }
}

fn has_weak_key_size(snippet: &str) -> bool {
    snippet.contains("1024") || snippet.contains("512") || snippet.contains("768")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(
        rule_id: &str,
        algo: &str,
        sev: Severity,
        threat: QuantumThreatType,
        hndl: bool,
        snippet: &str,
        in_test: bool,
        hybrid: bool,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            algorithm: algo.to_string(),
            category: "Crypto".to_string(),
            severity: sev,
            confidence: 0.95,
            file_path: "src/lib.rs".to_string(),
            start_line: 10,
            end_line: 10,
            code_snippet: snippet.to_string(),
            ast_node_kind: "call_expression".to_string(),
            suggested_replacement: "ML-KEM-768".to_string(),
            nist_standard: "NIST FIPS 203".to_string(),
            rust_crate_suggestion: "ml-kem".to_string(),
            quantum_threat: threat,
            hndl_exposed: hndl,
            in_test_context: in_test,
            hybrid_pqc_detected: hybrid,
        }
    }

    #[test]
    fn empty_findings_yields_perfect_score() {
        let risk = assess_risk(&[], &[]);
        assert_eq!(risk.quantum_readiness_score, 100.0);
        assert_eq!(risk.migration_priority, MigrationPriority::P3Monitor);
    }

    #[test]
    fn hndl_and_weak_key_increase_penalty_and_priority() {
        let rsa_1024 = sample_finding(
            "QS-RS-001",
            "RSA",
            Severity::Critical,
            QuantumThreatType::ShorAsymmetric,
            true,
            "RsaPrivateKey::new(&mut rng, 1024)",
            false,
            false,
        );
        let risk = assess_risk(&[rsa_1024], &[]);
        assert_eq!(risk.migration_priority, MigrationPriority::P0Immediate);
        assert_eq!(risk.shor_vulnerable_count, 1);
        assert_eq!(risk.hndl_exposed_count, 1);
        // 20 * 1.25 * 1.30 = 32.5 -> score = 67.5
        assert_eq!(risk.quantum_readiness_score, 67.5);
    }

    #[test]
    fn test_context_discounts_penalty() {
        let test_finding = sample_finding(
            "QS-RS-008",
            "MD5",
            Severity::High,
            QuantumThreatType::GroverOrWeakHash,
            false,
            "md5::compute(b\"hello\")",
            true,
            false,
        );
        let risk = assess_risk(&[test_finding], &[]);
        assert_eq!(risk.grover_or_weak_count, 1);
        assert_eq!(risk.migration_priority, MigrationPriority::P3Monitor);
        // 10 * 0.25 = 2.5 -> score = 97.5
        assert_eq!(risk.quantum_readiness_score, 97.5);
    }

    #[test]
    fn scoring_is_reproducible() {
        let f = sample_finding(
            "QS-RS-003",
            "ECDSA",
            Severity::High,
            QuantumThreatType::ShorAsymmetric,
            false,
            "ecdsa::SigningKey::random(&mut rng)",
            false,
            false,
        );
        let r1 = assess_risk(&[f.clone()], &[]);
        let r2 = assess_risk(&[f], &[]);
        assert_eq!(r1.quantum_readiness_score, r2.quantum_readiness_score);
        assert_eq!(r1.migration_priority, r2.migration_priority);
    }
}
