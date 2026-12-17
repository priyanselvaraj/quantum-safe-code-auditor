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
