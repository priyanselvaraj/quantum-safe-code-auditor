# Quantum-Safe Code Auditor (`qsaudit`)

A modular monorepo for scanning Rust codebases for quantum-vulnerable cryptography (`RSA`, `ECDSA`, `ECDH`, `Ed25519`, `DH`, `DSA`), persisting compliance posture in MySQL via Spring Boot, and orchestrating AI-assisted NIST Post-Quantum Cryptography (`FIPS 203` ML-KEM, `FIPS 204` ML-DSA, `FIPS 205` SLH-DSA) migration guidance.

## Architecture

```text
qsaudit/
├── cli/      # Rust CLI scanner (tree-sitter-rust AST scanning, SARIF/JSON/table output)
├── api/      # Spring Boot 3.4 REST API (Maven, Spring Data JPA, Flyway, MySQL)
├── llm/      # Python FastAPI LLM analysis service (Gemini / OpenAI / Ollama + heuristic fallback)
├── shared/   # OpenAPI 3.0 contract (openapi.yaml)
└── db/       # Flyway MySQL migrations & NIST PQC mapping seeds
```

## Quickstart

### 1. Rust CLI (`cli/`)

```bash
cd cli
cargo test
cargo run -- mappings
cargo run -- scan ./tests/fixtures --format table
cargo run -- scan ./tests/fixtures --format json --api-url http://localhost:8080 --project demo-rust-app
```

### 2. MySQL + Backend API + LLM Service (Docker Compose)

```bash
docker compose up -d
```

Or run services individually:

- **LLM Service (`llm/`)**:
  ```bash
  cd llm
  pip install -r requirements.txt
  uvicorn app.main:app --reload --port 8000
  ```
  Supports `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `OLLAMA_BASE_URL` (falls back to deterministic PQC guidance when no key is set).

- **Spring Boot API (`api/`)**:
  Requires JDK 21, Maven, and MySQL 8+ (configured via `DB_URL`, `DB_USER`, `DB_PASSWORD`, `LLM_SERVICE_URL`):
  ```bash
  cd api
  mvn test
  mvn spring-boot:run
  ```

## Key API Endpoints

- `GET /api/v1/pqc-mappings` — NIST PQC migration rules
- `POST /api/v1/scans` — Ingest scan results from `qsaudit` CLI
- `GET /api/v1/scans/{scanId}/findings` — List findings for a scan
- `PATCH /api/v1/findings/{findingId}/status` — Triage finding (`OPEN`, `MITIGATED`, `FALSE_POSITIVE`, etc.)
- `POST /api/v1/findings/{findingId}/analyze` — Run AI vulnerability & migration analysis
- `GET /api/v1/projects/{projectSlug}/compliance` — Track quantum-readiness score over time
