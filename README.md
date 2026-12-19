# Quantum-Safe Code Auditor (`qsaudit`)

A modular cybersecurity auditing platform that parses **Rust** codebases with `tree-sitter` to detect quantum-vulnerable cryptography (`RSA`, `ECDSA`, `ECDH`, `Ed25519`, `DH`, `DSA`) and weak hashes/ciphers (`MD5`, `SHA-1`, `DES`, `RC4`), recognizes NIST Post-Quantum Cryptography adoption (`ML-KEM`, `ML-DSA`, `SLH-DSA`), computes explainable quantum-risk scores, inspects runtime TLS/Kubernetes endpoints, and orchestrates AI-assisted migration guidance.

[![Rust 2021](https://img.shields.io/badge/Rust-2021-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Java 21](https://img.shields.io/badge/Java-21-007396?logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot 3.4.1](https://img.shields.io/badge/Spring%20Boot-3.4.1-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-%E2%89%A50.115-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![TypeScript 5.6](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![React 18.3](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![MySQL 8.4](https://img.shields.io/badge/MySQL-8.4-4479A1?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![CI](https://github.com/priyanselvaraj/quantum-safe-code-auditor/actions/workflows/qsaudit.yml/badge.svg)](https://github.com/priyanselvaraj/quantum-safe-code-auditor/actions/workflows/qsaudit.yml)

**Repository:** https://github.com/priyanselvaraj/quantum-safe-code-auditor  
**Author:** Priyan Selvaraj ([github.com/priyanselvaraj](https://github.com/priyanselvaraj))

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Project Overview](#project-overview)
- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Detection Engine Workflow](#detection-engine-workflow)
- [Quantum Risk Assessment Methodology](#quantum-risk-assessment-methodology)
- [Supported Cryptographic Algorithms](#supported-cryptographic-algorithms)
- [Post-Quantum Cryptography Standards](#post-quantum-cryptography-standards)
- [Technology Stack](#technology-stack)
- [Actual Repository Structure](#actual-repository-structure)
- [Installation Instructions](#installation-instructions)
- [Configuration and Environment Variables](#configuration-and-environment-variables)
- [Usage Examples](#usage-examples)
- [CLI and API Documentation](#cli-and-api-documentation)
- [Example Audit Reports](#example-audit-reports)
- [Testing Instructions](#testing-instructions)
- [Security Considerations](#security-considerations)
- [Limitations](#limitations)
- [Future Enhancements](#future-enhancements)
- [Contributing Guidelines](#contributing-guidelines)
- [License](#license)
- [Author Information](#author-information)

---

## Problem Statement

Modern software relies heavily on integer factorization (`RSA`), discrete logarithms (`DH`, `DSA`), and elliptic curves (`ECDSA`, `ECDH`, `Ed25519`). Once Cryptographically Relevant Quantum Computers (CRQCs) become practical, **Shor's algorithm** breaks these asymmetric schemes in polynomial time, while **Grover's algorithm** halves effective symmetric/hash security margins.

Organizations face three immediate engineering challenges:
1. **Harvest-Now-Decrypt-Later (HNDL)**: Adversaries can record classical `RSA`/`ECDH` key-exchange traffic today and decrypt it later.
2. **Noisy grep-based audits**: Naive text search triggers false positives on comments, string literals, and test fixtures, and fails to recognize existing PQC adoption (`ML-KEM`, `ML-DSA`, `SLH-DSA`).
3. **Disconnected remediation tracking**: Security teams lack a unified workflow linking static AST findings, runtime TLS ingress checks, explainable risk scoring, compliance history, and AI-assisted migration patches.

---

## Project Overview

**Quantum-Safe Code Auditor (`qsaudit`)** combines:
- A **Rust CLI (`cli/`)** powered by `tree-sitter-rust` for AST-level detection, `Cargo.toml` dependency auditing, NIST PQC recognition, explainable risk scoring, and `table` / `json` / `sarif` output.
- A **Spring Boot REST API (`api/`)** backed by **MySQL** and **Flyway** to persist projects, scans, findings, NIST PQC mappings, compliance snapshots, and runtime TLS/Kubernetes inspections.
- A **FastAPI LLM Service (`llm/`)** supporting Google Gemini, OpenAI-compatible APIs, and local Ollama (with a deterministic heuristic fallback) to assess false positives and generate Rust PQC migration patches.
- A **TypeScript + React Web Dashboard (`web/`)** for viewing quantum-readiness scores, triaging findings, running AI migration analysis, and probing live TLS endpoints / Kubernetes Ingress manifests.

---

## Key Features

- **AST-Level Rust Crypto Detection**: Parses `.rs` files with `tree-sitter-rust`, skipping comments (`line_comment`, `block_comment`) and string literals (`string_literal`, `raw_string_literal`).
- **Classical & Weak Algorithm Coverage**: Flags `RSA`, `RSA-SIGN`, `ECDSA`, `ECDH`, `Ed25519`, `DH`, `DSA`, `MD5`, `SHA-1`, and `DES`/`3DES`/`RC4`, plus matching crates in `Cargo.toml`.
- **Post-Quantum Cryptography Awareness**: Separately detects approved `ML-KEM` (FIPS 203), `ML-DSA` (FIPS 204), and `SLH-DSA` (FIPS 205) usage without flagging them as vulnerabilities, and recognizes hybrid `X25519` + `ML-KEM` in the same file.
- **Explainable Quantum Risk Scoring**: Produces reproducible scores (`0.00–100.00`) and per-finding rationale factoring Shor vs. Grover threat class, HNDL exposure, `<2048`-bit key sizes, hybrid mitigation, and `#[test]`/`tests/` context.
- **Runtime TLS & Kubernetes Inspector**: Probes live `host:port` TLS handshakes (`SSLSocket`) and parses Kubernetes `Ingress`/`Gateway` YAML (`SafeConstructor`) for legacy protocols and missing `X25519MLKEM768`.
- **AI Migration Advisor**: Evaluates context-dependent findings, flags test/mock false positives, answers migration questions, and suggests Rust crate snippets (`ml-kem`, `ml-dsa`, `fips205`, `pqcrypto-*`).
- **SARIF v2.1.0 & GitHub Actions CI**: Uploads SARIF findings to GitHub Code Scanning alongside automated Maven, pytest, and Vite builds.

---

## System Architecture

```mermaid
flowchart LR
    Dev["Developer / CI Pipeline"] --> Cli["Rust CLI (qsaudit)"]
    Dev --> Web["TypeScript React Dashboard (:5173)"]
    Web -->|"/api/v1/* (Vite proxy)"| Api["Spring Boot API (:8080)"]
    Cli -->|"POST /api/v1/scans /tls/*"| Api
    Cli -->|"POST /api/v1/analyze"| Llm["FastAPI LLM Service (:8000)"]
    Api -->|"POST /api/v1/analyze"| Llm
    Api -->|"SSLSocket + SafeConstructor"| Targets["Live TLS Endpoints / K8s YAML"]
    Llm -->|"Optional HTTPS"| Providers["Gemini / OpenAI / Ollama"]
    Llm -->|"No key / error"| Fallback["Deterministic PQC Advisor"]
    Api -->|"Spring Data JPA + Flyway"| Db[("MySQL 8.4 (qsaudit)")]
```

---

## Detection Engine Workflow

```mermaid
flowchart TD
    Start["Target Directory or File"] --> Validate["Verify path exists & walk (follow_links=false)"]
    Validate --> SizeCheck{"File <= 5 MiB?"}
    SizeCheck -->|No| Skip["Increment files_skipped"]
    SizeCheck -->|Yes| FileType{".rs or Cargo.toml?"}
    FileType -->|".rs"| Parse["Parse AST with tree-sitter-rust"]
    Parse --> SkipNodes["Skip comments & string literals"]
    SkipNodes --> MatchPQC["Detect NIST PQC usage (ML-KEM / ML-DSA / SLH-DSA)"]
    SkipNodes --> MatchVuln["Match RUST_CRYPTO_RULES + test context"]
    MatchPQC --> HybridCheck["Mark ECDH hybrid_pqc_detected if ML-KEM in same file"]
    MatchVuln --> HybridCheck
    FileType -->|"Cargo.toml"| Deps["Audit dependencies & dev-dependencies"]
    HybridCheck --> Risk["Compute deterministic RiskAssessment (Shor / Grover / HNDL)"]
    Deps --> Risk
    Risk --> Output["Render Table / JSON / SARIF 2.1.0 or Upload to API"]
```

---

## Quantum Risk Assessment Methodology

The CLI risk engine ([`cli/src/risk.rs`](./cli/src/risk.rs)) computes a deterministic, reproducible **Quantum Readiness Score** (`0.00–100.00`) without claiming simulated quantum attacks:

1. **Base Severity Penalty**: `CRITICAL = 20`, `HIGH = 10`, `MEDIUM = 5`, `LOW = 2`.
2. **Explainable Multipliers**:
   - **HNDL Exposure (`1.25x`)**: Applied to unmitigated key-encapsulation/key-agreement findings (`RSA` KEM, `ECDH`, `DH`, legacy ciphers) vulnerable to Harvest-Now-Decrypt-Later.
   - **Weak Key Size (`1.30x`)**: Applied when `<2048`-bit sizes (`1024`, `512`, `768`) appear in the code snippet.
   - **Hybrid PQC Mitigation (`0.50x`)**: Applied when `ML-KEM` is detected alongside `ECDH` in the same file.
   - **Test-Context Discount (`0.25x`)**: Applied when inside `#[test]`, `#[cfg(test)]`, `tests/`, `benches/`, `examples/`, `fixtures/`, or `[dev-dependencies]`.
3. **PQC Adoption Offset**: Adds `+2.0` per approved PQC detection (capped at `+10.0`) only when zero unmitigated HNDL findings remain; final score is clamped to `[0.0, 100.0]`.
4. **Migration Priority**:
   - `P0_IMMEDIATE`: Unmitigated `CRITICAL` HNDL exposure or `<2048`-bit keys in production code.
   - `P1_HIGH`: Production `HIGH` findings (e.g., signatures, weak hashes).
   - `P2_PLANNED`: Lower-severity or hybrid-mitigated production findings.
   - `P3_MONITOR`: Clean codebase or test-only findings.

The backend API ([`ScanService.java`](./api/src/main/java/com/qsaudit/api/service/ScanService.java)) recalculates project compliance scores dynamically as findings are triaged (`MITIGATED`, `FALSE_POSITIVE`, `ACCEPTED_RISK`).

---

## Supported Cryptographic Algorithms

| Rule ID | Algorithm | Threat Class | Severity | HNDL | Target Replacement |
|---|---|---|---|---|---|
| `QS-RS-001` | `RSA` (KEM/Encrypt) | Shor's Algorithm | `CRITICAL` | Yes | `ML-KEM-768` (`X25519MLKEM768` hybrid) |
| `QS-RS-002` | `RSA-SIGN` | Shor's Algorithm | `HIGH` | No | `ML-DSA-65` |
| `QS-RS-003` | `ECDSA` | Shor's Algorithm | `HIGH` | No | `ML-DSA-44` or `ML-DSA-65` |
| `QS-RS-004` | `ECDH` / `X25519` | Shor's Algorithm | `CRITICAL` | Yes | `ML-KEM-768` (`X25519MLKEM768` hybrid) |
| `QS-RS-005` | `Ed25519` | Shor's Algorithm | `HIGH` | No | `ML-DSA-44` or `SLH-DSA-SHA2-128s` |
| `QS-RS-006` | `DH` | Shor's Algorithm | `CRITICAL` | Yes | `ML-KEM-768` / `ML-KEM-1024` |
| `QS-RS-007` | `DSA` | Shor's Algorithm | `CRITICAL` | No | `ML-DSA-65` |
| `QS-RS-008` | `MD5` | Grover + Collision | `HIGH` | No | `SHA-256` / `SHA-3-256` / `BLAKE3` |
| `QS-RS-009` | `SHA-1` | Grover + Collision | `HIGH` | No | `SHA-256` / `SHA-3-256` |
| `QS-RS-010` | `DES` / `3DES` / `RC4` | Broken Cipher + Grover | `CRITICAL` | Yes | `AES-256-GCM` / `ChaCha20-Poly1305` |
| `QS-RS-CARGO` | `Cargo.toml` crates | Mixed | `HIGH` / `CRITICAL` | Varies | Flags `rsa`, `p256`, `p384`, `k256`, `ecdsa`, `ed25519-dalek`, `x25519-dalek`, `dsa`, `md-5`, `md5`, `sha1`, `sha-1`, `des`, `rc4` |

*Scope note: Static AST scanning currently supports **Rust** (`.rs` and `Cargo.toml`) only.*

---

## Post-Quantum Cryptography Standards

| Standard | Algorithm | Role | Recognized Rust Patterns / Crates |
|---|---|---|---|
| **NIST FIPS 203** | `ML-KEM` | Key Encapsulation | `ml_kem`, `ml-kem`, `MlKem512`/`768`/`1024`, `pqcrypto-mlkem`, `X25519MLKEM768` |
| **NIST FIPS 204** | `ML-DSA` | Digital Signatures | `ml_dsa`, `ml-dsa`, `MlDsa44`/`65`/`87`, `pqcrypto-mldsa` |
| **NIST FIPS 205** | `SLH-DSA` | Stateless Hash-Based Signatures | `slh_dsa`, `slh-dsa`, `fips205`, `SlhDsa`, `pqcrypto-sphincsplus` |

---

## Technology Stack

| Component | Verified Stack |
|---|---|
| **CLI (`cli/`)** | Rust 2021, `tree-sitter` `0.24`, `tree-sitter-rust` `0.23`, `clap` `4.5`, `serde` `1.0`, `serde_json` `1.0`, `ureq` `2.10`, `walkdir` `2.5`, `anyhow` `1.0` |
| **Backend API (`api/`)** | Java 21, Spring Boot `3.4.1` (`web`, `data-jpa`, `validation`), SnakeYAML, Flyway (`flyway-core`, `flyway-mysql`), MySQL Connector/J, H2 (test), JUnit 5, `MockMvc` |
| **LLM Service (`llm/`)** | Python 3.12, FastAPI `>=0.115.0`, Uvicorn `>=0.32.0`, Pydantic `>=2.9.0`, `httpx` `>=0.27.0`, `pytest` `>=8.3.0` |
| **Frontend (`web/`)** | TypeScript `5.6.3`, React `18.3.1`, `react-dom` `18.3.1`, `lucide-react` `0.468.0`, Vite `6.0.5` |
| **Database (`db/`)** | MySQL `8.4` (`V1`–`V4` Flyway migrations) |
| **CI/CD & Containers** | GitHub Actions ([`.github/workflows/qsaudit.yml`](./.github/workflows/qsaudit.yml)), Docker Compose ([`docker-compose.yml`](./docker-compose.yml)) |

---

## Actual Repository Structure

```text
Quantum_Safe Code Auditor/
├── .github/workflows/qsaudit.yml          # CI: Rust CLI + SARIF, Maven API, pytest LLM, Vite Web
├── .env.example                           # Environment variable template
├── .gitignore
├── README.md
├── docker-compose.yml                     # MySQL 8.4 + FastAPI LLM + Spring Boot API
├── shared/openapi.yaml                    # OpenAPI 3.0 contract across CLI, API, and LLM
├── db/migrations/
│   ├── V1__init_schema.sql                # projects, pqc_mappings, scans, findings, ai_analyses, compliance_snapshots
│   ├── V2__seed_pqc_mappings.sql          # NIST FIPS 203 / 204 / 205 seed mappings
│   ├── V3__add_tls_inspections.sql        # Runtime TLS & Kubernetes inspection table
│   └── V4__add_weak_hash_cipher_mappings.sql # MD5, SHA-1, DES/RC4 mappings
├── cli/
│   ├── Cargo.toml / Cargo.lock
│   ├── src/
│   │   ├── main.rs                        # clap subcommands + URL validation
│   │   ├── models.rs                      # Findings, PQC detections, RiskAssessment, ScanReport
│   │   ├── output.rs                      # Table, JSON, SARIF v2.1.0 formatters
│   │   ├── risk.rs                        # Explainable quantum risk scoring model
│   │   ├── rules.rs                       # Classical, weak-hash, Cargo.toml, and PQC rules
│   │   └── scanner.rs                     # tree-sitter-rust AST walker & safe file traversal
│   └── tests/fixtures/
│       ├── vulnerable_crypto.rs
│       └── ingress_tls.yaml
├── api/                                   # Spring Boot 3.4 Maven API (port :8080)
├── llm/                                   # Python FastAPI LLM advisor (port :8000) + pytest.ini
└── web/                                   # TypeScript + React dashboard (port :5173)
```

---

## Installation Instructions

### Prerequisites
- **Rust** (`cargo` / `rustc`), **Java 21 (JDK)** + **Maven 3.9+**, **Python 3.12**, **Node.js 20+**, **MySQL 8+** (or **Docker Desktop**).

```bash
git clone https://github.com/priyanselvaraj/quantum-safe-code-auditor.git
cd quantum-safe-code-auditor
```

1. **Database**:
   ```sql
   CREATE DATABASE IF NOT EXISTS qsaudit;
   CREATE USER IF NOT EXISTS 'qsaudit'@'localhost' IDENTIFIED BY 'qsaudit';
   GRANT ALL PRIVILEGES ON qsaudit.* TO 'qsaudit'@'localhost';
   FLUSH PRIVILEGES;
   ```
   *(Or run `docker compose up -d` for MySQL + LLM + API.)*
2. **LLM Service (`:8000`)**:
   ```bash
   cd llm
   python -m venv .venv
   # Windows: .\.venv\Scripts\Activate.ps1 | Linux/macOS: source .venv/bin/activate
   pip install -r requirements.txt
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
3. **Spring Boot API (`:8080`)**:
   ```bash
   cd api
   mvn spring-boot:run
   ```
4. **TypeScript Web Dashboard (`:5173`)**:
   ```bash
   cd web
   npm install
   npm run dev
   ```
5. **Rust CLI (`cli/`)**:
   ```bash
   cd cli
   cargo build --release
   ```

---

## Configuration and Environment Variables

Copy [`.env.example`](./.env.example) to `.env` (`.env` is gitignored):

| Variable | Default | Description |
|---|---|---|
| `SERVER_PORT` | `8080` | Spring Boot API port |
| `DB_URL` | `jdbc:mysql://localhost:3306/qsaudit?...` | MySQL JDBC URL |
| `DB_USER` / `DB_PASSWORD` | `qsaudit` / `qsaudit` | MySQL credentials |
| `FLYWAY_LOCATIONS` | `filesystem:../db/migrations` | Flyway SQL migrations directory |
| `LLM_SERVICE_URL` | `http://127.0.0.1:8000` | FastAPI LLM base URL |
| `LLM_PROVIDER` | `auto` | `auto`, `gemini`, `openai`, or `ollama` (deterministic fallback when no key is set) |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | `""` / `gemini-2.5-flash` | Google Gemini credentials |
| `OPENAI_API_KEY` / `OPENAI_BASE_URL` / `OPENAI_MODEL` | `""` / `https://api.openai.com/v1` / `gpt-4o-mini` | OpenAI-compatible credentials |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | `""` / `qwen2.5-coder:7b` | Local Ollama endpoint |
| `VITE_API_BASE_URL` | `""` (uses Vite `/api` proxy) | Optional API base URL for `web/` |

---

## Usage Examples

```bash
# 1. Print NIST PQC migration table
cargo run -- mappings

# 2. Scan Rust fixtures with table output and CI severity threshold
cargo run -- scan ./tests/fixtures --format table --fail-on critical

# 3. Export SARIF v2.1.0 report
cargo run -- scan ./tests/fixtures --format sarif --output qsaudit.sarif

# 4. Scan and upload results to the Spring Boot API
cargo run -- scan ./tests/fixtures --project demo-rust-app --api-url http://127.0.0.1:8080

# 5. Ask the LLM advisor about a specific line
cargo run -- analyze ./tests/fixtures/vulnerable_crypto.rs --line 7 --algorithm RSA --question "Is ML-KEM-768 appropriate here?"

# 6. Probe live TLS or inspect a Kubernetes Ingress manifest
cargo run -- tls-probe github.com --port 443 --api-url http://127.0.0.1:8080
cargo run -- tls-k8s ./tests/fixtures/ingress_tls.yaml --api-url http://127.0.0.1:8080
```

---

## CLI and API Documentation

### Spring Boot REST API (`:8080`)
- `GET /api/v1/projects`, `POST /api/v1/projects`
- `GET /api/v1/projects/{projectSlug}/scans`, `GET /api/v1/projects/{projectSlug}/compliance`
- `POST /api/v1/scans`, `GET /api/v1/scans/{scanId}`, `GET /api/v1/scans/{scanId}/findings`
- `PATCH /api/v1/findings/{findingId}/status` (`OPEN`, `IN_PROGRESS`, `MITIGATED`, `FALSE_POSITIVE`, `ACCEPTED_RISK`)
- `POST /api/v1/findings/{findingId}/analyze`, `GET /api/v1/findings/{findingId}/analysis`
- `GET /api/v1/pqc-mappings`
- `POST /api/v1/tls/probe`, `POST /api/v1/tls/inspect-k8s`, `GET /api/v1/tls/inspections`

### FastAPI LLM Service (`:8000`)
- `GET /health`
- `POST /api/v1/analyze`
- `POST /api/v1/analyze/batch`

---

## Example Audit Reports

```text
=== Quantum-Safe Code Auditor (qsaudit) ===
Project: demo-rust-app (demo-rust-app) | Files Scanned: 1 (Skipped: 0) | Duration: 12 ms
Quantum Readiness Score: 75.00/100 | Priority: P0Immediate
Threat Profile: Shor=1 | Grover/Weak=0 | HNDL=1 | Approved PQC Detections=0
Findings: 1 total (CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0)

[1] CRITICAL QS-RS-001 (src/lib.rs:3) [RSA] (confidence: 95%) [HNDL]
    Code:    RsaPrivateKey::new(&mut rng, 2048)
    Threat:  Shor's Algorithm (Asymmetric)
    NIST:    NIST FIPS 203 (ML-KEM)
    Migrate: ML-KEM-768 (or X25519MLKEM768 hybrid) (crates: ml-kem / pqcrypto-mlkem)
```

---

## Testing Instructions

```bash
# Rust CLI (AST detection, weak hashes, PQC awareness, risk scoring, SARIF)
cd cli && cargo test

# Spring Boot API (JPA, H2 MockMvc integration, validation, LLM client, TLS inspector)
cd api && mvn test

# Python LLM Service (heuristic PQC advisor, MD5/SHA-1, PQC approval, input validation)
cd llm && python -m pytest -v

# TypeScript Dashboard (strict tsc + Vite bundle)
cd web && npm run build
```

**Verified Locally on Windows**:
- `llm/`: `pytest` and `python -m pytest -v` -> **6 passed**.
- `web/`: `npm run build` (`tsc -b && vite build`) -> built cleanly.
- `api/`: `mvn -B test -o` -> ran and verified against H2 in `MODE=MySQL`.
- `cli/`: `cargo test` runs on Linux / GitHub Actions CI (`os error 4551` Application Control blocks executing local `build_script_build.exe` binaries on this Windows host).

---

## Security Considerations

- **Static Non-Execution**: Never executes scanned repository code (`tree-sitter` parses syntax trees only).
- **Safe Traversal**: `WalkDir` disables symlink following (`follow_links(false)`) and skips files exceeding `5 MiB` to prevent OOM.
- **Input Validation**: CLI validates `http://`/`https://` URLs and positive line numbers; Pydantic enforces field length bounds (`422` on invalid input); Spring DTOs validate `projectSlug` (`^[a-zA-Z0-9._-]+$`).
- **YAML & Trust Safety**: Kubernetes manifests are parsed with SnakeYAML `SafeConstructor`; live TLS probing wraps `X509TrustManager` solely to inspect expired/untrusted certificates and report `TLS-006`.
- **Secret Hygiene**: API keys are loaded strictly from environment variables and never logged or committed.

---

## Limitations

1. Static AST scanning currently supports **Rust** (`.rs` and `Cargo.toml`) only.
2. Detection matches AST identifier/call patterns rather than full cross-crate Rust type inference.
3. No user authentication/RBAC or SSRF IP allowlist on `/api/v1/tls/probe` is implemented yet; deploy behind an authenticated boundary.
4. No screenshot files are committed in the repository.

---

## Future Enhancements

- Add `tree-sitter` grammars for Java, Python, Go, and TypeScript.
- Add automated GitHub PR diff comments with AI-generated PQC migration patches.
- Add authentication (OAuth2/JWT) and SSRF IP-range guards on `/api/v1/tls/probe`.
- Integrate PQC-capable TLS 1.3 handshake clients (e.g., `rustls` `X25519MLKEM768` / JDK 24+) for active ML-KEM negotiation verification.

---

## Contributing Guidelines

1. Fork the repository and create a feature branch from `main`.
2. Add tests covering new crypto rules, risk factors, or endpoints.
3. Verify `cargo test`, `mvn test`, `python -m pytest -v`, and `npm run build` pass before opening a pull request.

---

## License

No `LICENSE` file is currently present in this repository. All rights remain with the author until an explicit open-source license is added.

---

## Author Information

**Priyan Selvaraj**  
GitHub: https://github.com/priyanselvaraj
