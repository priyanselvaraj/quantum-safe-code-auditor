-- V1__init_schema.sql
-- Initial MySQL 8+ schema for Quantum-Safe Code Auditor (qsaudit)

CREATE TABLE IF NOT EXISTS projects (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    slug VARCHAR(120) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    repository_url VARCHAR(512) NULL,
    default_branch VARCHAR(120) NOT NULL DEFAULT 'main',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pqc_mappings (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    vulnerable_algorithm VARCHAR(64) NOT NULL UNIQUE,
    algorithm_family VARCHAR(64) NOT NULL,
    quantum_threat VARCHAR(128) NOT NULL,
    severity ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') NOT NULL,
    nist_pqc_standard VARCHAR(128) NOT NULL,
    recommended_replacement VARCHAR(128) NOT NULL,
    rust_crate_suggestion VARCHAR(255) NOT NULL,
    migration_notes TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scans (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    project_id BIGINT NOT NULL,
    target_path VARCHAR(512) NOT NULL,
    commit_sha VARCHAR(64) NULL,
    branch VARCHAR(120) NULL,
    scanner_version VARCHAR(32) NOT NULL,
    status ENUM('RUNNING', 'COMPLETED', 'FAILED') NOT NULL DEFAULT 'COMPLETED',
    files_scanned INT NOT NULL DEFAULT 0,
    total_findings INT NOT NULL DEFAULT 0,
    critical_count INT NOT NULL DEFAULT 0,
    high_count INT NOT NULL DEFAULT 0,
    medium_count INT NOT NULL DEFAULT 0,
    low_count INT NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_scans_project FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    INDEX idx_scans_project_completed (project_id, completed_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS findings (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL,
    pqc_mapping_id BIGINT NULL,
    rule_id VARCHAR(64) NOT NULL,
    algorithm VARCHAR(64) NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') NOT NULL,
    confidence DECIMAL(4,3) NOT NULL DEFAULT 0.900,
    file_path VARCHAR(512) NOT NULL,
    start_line INT NOT NULL,
    end_line INT NOT NULL,
    code_snippet TEXT NOT NULL,
    ast_node_kind VARCHAR(64) NOT NULL,
    suggested_replacement VARCHAR(255) NOT NULL,
    nist_standard VARCHAR(128) NULL,
    status ENUM('OPEN', 'IN_PROGRESS', 'MITIGATED', 'FALSE_POSITIVE', 'ACCEPTED_RISK') NOT NULL DEFAULT 'OPEN',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    CONSTRAINT fk_findings_mapping FOREIGN KEY (pqc_mapping_id) REFERENCES pqc_mappings(id) ON DELETE SET NULL,
    INDEX idx_findings_scan_severity (scan_id, severity),
    INDEX idx_findings_status (status),
    INDEX idx_findings_algorithm (algorithm)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ai_analyses (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    finding_id BIGINT NOT NULL UNIQUE,
    model_name VARCHAR(120) NOT NULL,
    is_false_positive BOOLEAN NOT NULL DEFAULT FALSE,
    false_positive_reason TEXT NULL,
    risk_explanation TEXT NOT NULL,
    migration_guidance TEXT NOT NULL,
    recommended_pqc_variant VARCHAR(128) NOT NULL,
    suggested_patch TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ai_analyses_finding FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS compliance_snapshots (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    project_id BIGINT NOT NULL,
    scan_id BIGINT NOT NULL UNIQUE,
    quantum_readiness_score DECIMAL(5,2) NOT NULL,
    open_findings INT NOT NULL DEFAULT 0,
    resolved_findings INT NOT NULL DEFAULT 0,
    false_positives INT NOT NULL DEFAULT 0,
    snapshot_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_compliance_project FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT fk_compliance_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    INDEX idx_compliance_project_time (project_id, snapshot_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
