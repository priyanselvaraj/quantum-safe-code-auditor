from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_analyze_rsa_recommends_ml_kem():
    payload = {
        "findingId": 1,
        "ruleId": "QS-RS-001",
        "algorithm": "RSA",
        "category": "Asymmetric Encryption",
        "severity": "CRITICAL",
        "filePath": "src/crypto/tls.rs",
        "startLine": 42,
        "codeSnippet": "let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;",
        "question": "Is ML-KEM-768 appropriate here?",
    }
    resp = client.post("/api/v1/analyze", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["isFalsePositive"] is False
    assert "ML-KEM-768" in body["recommendedPqcVariant"]
    assert "ML-KEM-768" in body["migrationGuidance"]


def test_analyze_marks_test_file_false_positive():
    payload = {
        "ruleId": "QS-RS-002",
        "algorithm": "ECDSA",
        "category": "Digital Signature",
        "severity": "HIGH",
        "filePath": "tests/ecdsa_smoke_test.rs",
        "startLine": 12,
        "codeSnippet": "let signing_key = SigningKey::random(&mut OsRng);",
    }
    resp = client.post("/api/v1/analyze", json=payload)
    assert resp.status_code == 200
    assert resp.json()["isFalsePositive"] is True


def test_analyze_weak_hash_md5_recommends_sha256():
    payload = {
        "ruleId": "QS-RS-008",
        "algorithm": "MD5",
        "category": "Weak Hash",
        "severity": "HIGH",
        "filePath": "src/hash.rs",
        "startLine": 5,
        "codeSnippet": "let digest = md5::compute(data);",
    }
    resp = client.post("/api/v1/analyze", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["isFalsePositive"] is False
    assert "SHA-256" in body["recommendedPqcVariant"]


def test_analyze_recognizes_approved_pqc_algorithm():
    payload = {
        "ruleId": "INFO-PQC",
        "algorithm": "ML-KEM",
        "category": "Post-Quantum KEM",
        "severity": "LOW",
        "filePath": "src/pqc.rs",
        "startLine": 9,
        "codeSnippet": "let (dk, ek) = MlKem768::generate(&mut rng);",
    }
    resp = client.post("/api/v1/analyze", json=payload)
    assert resp.status_code == 200
    assert resp.json()["isFalsePositive"] is True


def test_analyze_rejects_invalid_line_number_and_batch():
    bad = client.post(
        "/api/v1/analyze",
        json={
            "ruleId": "QS-RS-001",
            "algorithm": "RSA",
            "category": "KEM",
            "severity": "CRITICAL",
            "filePath": "src/a.rs",
            "startLine": 0,
            "codeSnippet": "RsaPrivateKey::new(&mut rng, 2048)",
        },
    )
    assert bad.status_code == 422

    batch = client.post(
        "/api/v1/analyze/batch",
        json={
            "items": [
                {
                    "ruleId": "QS-RS-009",
                    "algorithm": "SHA-1",
                    "category": "Hash",
                    "severity": "HIGH",
                    "filePath": "src/legacy.rs",
                    "startLine": 8,
                    "codeSnippet": "let h = Sha1::new();",
                }
            ]
        },
    )
    assert batch.status_code == 200
    assert len(batch.json()) == 1
