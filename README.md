# Quantum-Safe Code Auditor (`qsaudit`)

A modular monorepo for scanning **Rust** codebases for quantum-vulnerable cryptography (`RSA`, `ECDSA`, `ECDH`, `Ed25519`, `DH`, `DSA`), persisting compliance posture in **MySQL** via **Spring Boot**, and orchestrating AI-assisted migration guidance toward **NIST Post-Quantum Cryptography** standards (`FIPS 203` ML-KEM, `FIPS 204` ML-DSA, `FIPS 205` SLH-DSA).

---

## Architecture

| Component | Stack | Role |
|---|---|---|
| [`cli/`](./cli) | Rust, `tree-sitter-rust`, `clap`, `ureq` | Fast AST scanner (ignoring comments & strings), `Cargo.toml` dependency audit, `table` / `json` / `sarif` output |
| [`api/`](./api) | Java 21, Spring Boot 3.4, Spring Data JPA, Flyway, MySQL | Project & scan persistence, NIST PQC mapping catalog, compliance scoring, LLM orchestration |
| [`llm/`](./llm) | Python 3.12, FastAPI, Pydantic, `httpx` | Context-aware risk explanation, false-positive detection, PQC variant & patch recommendations |
| [`web/`](./web) | TypeScript, React 18, Vite | Interactive PQC posture dashboard, finding triage, compliance trends, and AI migration drawer |
| [`shared/`](./shared) | OpenAPI 3.0 ([`openapi.yaml`](./shared/openapi.yaml)) | Shared REST contracts across CLI, API, Web UI, and LLM service |
| [`db/`](./db) | MySQL 8+, Flyway SQL migrations | Relational schema ([`V1__init_schema.sql`](./db/migrations/V1__init_schema.sql)) & NIST PQC seeds ([`V2__seed_pqc_mappings.sql`](./db/migrations/V2__seed_pqc_mappings.sql)) |

```text
qsaudit/
├── .github/workflows/   # GitHub Actions CI + SARIF security upload
├── cli/                 # Rust CLI scanner + tests/fixtures/vulnerable_crypto.rs
├── api/                 # Spring Boot 3.4 Maven API + H2 integration tests
├── llm/                 # Python FastAPI LLM analysis service + pytest suite
├── web/                 # TypeScript React dashboard (Vite)
├── shared/              # OpenAPI 3.0 contract (openapi.yaml)
├── db/                  # Flyway MySQL migrations & NIST PQC seed data
└── docker-compose.yml   # MySQL 8.4 + FastAPI LLM + Spring Boot API stack
```

---

## Detection Rules & NIST PQC Mappings

| Rule ID | Algorithm | Severity | NIST Standard | Recommended Replacement | Suggested Rust Crates |
|---|---|---|---|---|---|
| `QS-RS-001` | `RSA` | `CRITICAL` | NIST FIPS 203 (ML-KEM) | `ML-KEM-768` (or `X25519MLKEM768` hybrid) | `ml-kem` / `pqcrypto-mlkem` |
| `QS-RS-002` | `RSA-SIGN` | `HIGH` | NIST FIPS 204 (ML-DSA) | `ML-DSA-65` | `ml-dsa` / `pqcrypto-mldsa` |
| `QS-RS-003` | `ECDSA` | `HIGH` | NIST FIPS 204 (ML-DSA) | `ML-DSA-44` or `ML-DSA-65` | `ml-dsa` / `pqcrypto-mldsa` |
| `QS-RS-004` | `ECDH` | `CRITICAL` | NIST FIPS 203 (ML-KEM) | `ML-KEM-768` (`X25519MLKEM768` hybrid) | `ml-kem` / `pqcrypto-mlkem` |
| `QS-RS-005` | `Ed25519` | `HIGH` | NIST FIPS 204 / FIPS 205 | `ML-DSA-44` or `SLH-DSA-SHA2-128s` | `ml-dsa` / `pqcrypto-mldsa` / `fips205` |
| `QS-RS-006` | `DH` | `CRITICAL` | NIST FIPS 203 (ML-KEM) | `ML-KEM-768` / `ML-KEM-1024` | `ml-kem` / `pqcrypto-mlkem` |
| `QS-RS-007` | `DSA` | `CRITICAL` | NIST FIPS 204 (ML-DSA) | `ML-DSA-65` | `ml-dsa` / `pqcrypto-mldsa` |
| `QS-RS-CARGO` | `Cargo.toml` deps | `HIGH` / `CRITICAL` | NIST FIPS 203 / 204 / 205 | Flags `rsa`, `p256`, `p384`, `k256`, `ecdsa`, `ed25519-dalek`, `x25519-dalek`, `dsa` | `ml-kem` / `ml-dsa` / `fips205` |

---

## Quickstart

### Option A: Docker Compose (MySQL + LLM + API)

```bash
# Optional: set GEMINI_API_KEY, OPENAI_API_KEY, or OLLAMA_BASE_URL
# Without a key, llm/ uses its deterministic PQC heuristic advisor.
docker compose up -d
```

- Spring Boot API: `http://localhost:8080`
- LLM FastAPI Docs: `http://localhost:8000/docs`

### Option B: Run Locally (Windows PowerShell / Linux)

#### 1. Initialize MySQL 8+
Create the `qsaudit` database and user (Flyway applies `db/migrations/V1__init_schema.sql` and `V2__seed_pqc_mappings.sql` automatically when `api/` starts):

```sql
CREATE DATABASE IF NOT EXISTS qsaudit;
CREATE USER IF NOT EXISTS 'qsaudit'@'localhost' IDENTIFIED BY 'qsaudit';
GRANT ALL PRIVILEGES ON qsaudit.* TO 'qsaudit'@'localhost';
FLUSH PRIVILEGES;
```

#### 2. Start the LLM Service (`llm/`)
```powershell
cd llm
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
*(Use `--host 127.0.0.1` so `api/` reaches it directly over IPv4 without IPv6 `localhost` resolution issues on Windows.)*

#### 3. Start the Spring Boot API (`api/`)
```powershell
cd api
mvn spring-boot:run
```

#### 4. Start the TypeScript Web Dashboard (`web/`)
```powershell
cd web
npm install
npm run dev
```
Open `http://127.0.0.1:5173` in your browser (proxied to `http://127.0.0.1:8080/api`).

#### 5. Run the Rust CLI (`cli/`)
```bash
cd cli
cargo test
cargo run -- mappings
cargo run -- scan ./tests/fixtures --format table
cargo run -- scan ./tests/fixtures --format sarif --output report.sarif
cargo run -- scan ./tests/fixtures --project demo-rust-app --api-url http://127.0.0.1:8080
```

> **Windows note (`os error 4551`)**: If Windows Smart App Control / WDAC blocks Cargo `build_script_build.exe` inside `OneDrive`, run the CLI in WSL2 or via Docker from `cli/`:
> ```powershell
> docker run --rm -v "${PWD}:/app" -w /app rust:latest cargo test
> docker run --rm -v "${PWD}:/app" -w /app rust:latest cargo run -- scan ./tests/fixtures --project demo-rust-app --api-url http://host.docker.internal:8080
> ```

---

## Configuration (Environment Variables)

### Spring Boot API (`api/`)
| Variable | Default | Description |
|---|---|---|
| `SERVER_PORT` | `8080` | HTTP port for the Spring Boot API |
| `DB_URL` | `jdbc:mysql://localhost:3306/qsaudit?...` | MySQL JDBC connection string |
| `DB_USER` | `qsaudit` | MySQL username |
| `DB_PASSWORD` | `qsaudit` | MySQL password |
| `FLYWAY_LOCATIONS` | `filesystem:../db/migrations` | Path to Flyway SQL migrations |
| `LLM_SERVICE_URL` | `http://127.0.0.1:8000` | Base URL for the FastAPI LLM service |

### LLM Analysis Service (`llm/`)
| Variable | Default | Description |
|---|---|---|
| `LLM_PROVIDER` | `auto` | `auto`, `gemini`, `openai`, or `ollama` (falls back to deterministic PQC advisor if unset/unreachable) |
| `GEMINI_API_KEY` | `""` | Google Gemini API key |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model ID |
| `OPENAI_API_KEY` | `""` | OpenAI or OpenAI-compatible API key |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible `/v1` endpoint |
| `OPENAI_MODEL` | `gpt-4o-mini` | Model name for OpenAI-compatible provider |
| `OLLAMA_BASE_URL` | `""` | Local Ollama endpoint (e.g. `http://localhost:11434/v1`) |
| `OLLAMA_MODEL` | `qwen2.5-coder:7b` | Ollama model tag |

---

## API Reference

Full schema: [`shared/openapi.yaml`](./shared/openapi.yaml)

### Spring Boot API (`:8080`)
- `GET /api/v1/projects` — List registered projects
- `POST /api/v1/projects` — Create or update a project
- `GET /api/v1/projects/{projectSlug}/scans` — List scans for a project
- `POST /api/v1/scans` — Ingest a scan report from `qsaudit` CLI and record a compliance snapshot
- `GET /api/v1/scans/{scanId}` — Get scan summary and quantum-readiness score
- `GET /api/v1/scans/{scanId}/findings` — List findings for a scan
- `PATCH /api/v1/findings/{findingId}/status` — Update finding status (`OPEN`, `IN_PROGRESS`, `MITIGATED`, `FALSE_POSITIVE`, `ACCEPTED_RISK`) and recalculate compliance score
- `POST /api/v1/findings/{findingId}/analyze` — Run AI analysis via `llm/` and persist result in `ai_analyses`
- `GET /api/v1/findings/{findingId}/analysis` — Fetch cached AI analysis for a finding
- `GET /api/v1/projects/{projectSlug}/compliance` — Get quantum-readiness compliance history
- `GET /api/v1/pqc-mappings` — List seeded NIST PQC migration rules
- `POST /api/v1/tls/probe` — Probe a live `host:port` TLS handshake, cipher suite, certificate key/expiry, and PQC readiness
- `POST /api/v1/tls/inspect-k8s` — Inspect a Kubernetes `Ingress` / `Gateway` YAML manifest for weak TLS & missing `X25519MLKEM768`
- `GET /api/v1/tls/inspections` — List runtime TLS and Kubernetes inspection history

### LLM Service (`:8000`)
- `GET /health` — Service health check (`{"status": "ok"}`)
- `POST /api/v1/analyze` — Analyze a single crypto finding
- `POST /api/v1/analyze/batch` — Analyze multiple findings concurrently

---

## End-to-End Example (PowerShell)

```powershell
# 1. List NIST PQC mappings
Invoke-RestMethod http://127.0.0.1:8080/api/v1/pqc-mappings | Format-Table vulnerableAlgorithm, severity, nistPqcStandard, recommendedReplacement

# 2. Submit a scan
$scan = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/scans" -ContentType "application/json" -Body '{
  "projectSlug": "demo-rust-app",
  "projectName": "Demo Rust App",
  "targetPath": "./tests/fixtures",
  "scannerVersion": "0.1.0",
  "filesScanned": 1,
  "durationMs": 12,
  "findings": [{
    "ruleId": "QS-RS-001",
    "algorithm": "RSA",
    "category": "Asymmetric Encryption / KEM",
    "severity": "CRITICAL",
    "confidence": 0.95,
    "filePath": "vulnerable_crypto.rs",
    "startLine": 7,
    "endLine": 7,
    "codeSnippet": "let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;",
    "astNodeKind": "call_expression",
    "suggestedReplacement": "ML-KEM-768",
    "nistStandard": "NIST FIPS 203 (ML-KEM)"
  }]
}'

# 3. Trigger AI migration analysis on finding #1
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/findings/1/analyze" `
  -ContentType "application/json" `
  -Body '{"question":"Is ML-KEM-768 appropriate here?"}' | ConvertTo-Json

# 4. Mark finding #1 mitigated and inspect updated readiness score
Invoke-RestMethod -Method Patch -Uri "http://127.0.0.1:8080/api/v1/findings/1/status" `
  -ContentType "application/json" `
  -Body '{"status":"MITIGATED"}'

Invoke-RestMethod http://127.0.0.1:8080/api/v1/projects/demo-rust-app/compliance | Format-Table
```

---

## Testing

```powershell
# Spring Boot API (unit + H2 MockMvc integration tests)
cd api; mvn test

# Python LLM service (FastAPI TestClient suite)
cd llm; .\.venv\Scripts\python.exe -m pytest -v

# Rust CLI (tree-sitter AST & Cargo.toml tests)
cd cli; cargo test
```
