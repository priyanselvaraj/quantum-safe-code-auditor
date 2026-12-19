from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx

from .models import AnalyzeRequest, AnalyzeResponse
from .prompts import SYSTEM_PROMPT, build_user_prompt

TEST_PATH_RE = re.compile(r"(^|/|\\)(tests?|benches|examples|fixtures)(/|\\)|_test\.rs$", re.IGNORECASE)


def _deterministic_fallback(req: AnalyzeRequest, reason_prefix: str = "heuristic-pqc-advisor") -> AnalyzeResponse:
    """Provide context-aware PQC analysis when no external LLM API key is configured."""
    snippet_lower = req.code_snippet.lower()
    ctx_lower = (req.surrounding_context or "").lower()
    is_test = bool(
        TEST_PATH_RE.search(req.file_path)
        or "#[test]" in ctx_lower
        or "#[cfg(test)]" in ctx_lower
        or "mock" in snippet_lower
    )

    algo = req.algorithm.upper()
    if any(pqc in algo for pqc in ("ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM")):
        return AnalyzeResponse(
            findingId=req.finding_id,
            modelName=reason_prefix,
            isFalsePositive=True,
            falsePositiveReason="Code already references a NIST-standardized Post-Quantum Cryptography (PQC) algorithm.",
            riskExplanation=f"{algo} is an approved NIST post-quantum primitive (FIPS 203/204/205), not a classical Shor-vulnerable scheme.",
            migrationGuidance="No migration away from this PQC primitive is required; verify parameter set strength (e.g., ML-KEM-768, ML-DSA-65) and hybrid KDF correctness.",
            recommendedPqcVariant=algo,
            suggestedPatch=None,
        )
    if algo in {"RSA", "DH", "ECDH", "X25519"}:
        variant = "ML-KEM-768 (FIPS 203) / X25519MLKEM768 hybrid"
        risk = (
            f"{algo} relies on integer factorization or discrete logarithms, which Shor's algorithm solves in "
            "polynomial time. Key agreement and key encapsulation are exposed today to Harvest-Now-Decrypt-Later (HNDL) attacks."
        )
        guidance = (
            "Migrate key exchange / key encapsulation to NIST FIPS 203 ML-KEM-768. "
            "In Rust, prefer hybrid X25519 + ML-KEM-768 (`ml-kem` or `pqcrypto-mlkem`) so classical and post-quantum security hold simultaneously."
        )
        patch = (
            "// Cargo.toml: ml-kem = \"0.2\" (or pqcrypto-mlkem)\n"
            "use ml_kem::{KemCore, MlKem768};\n"
            "let (dk, ek) = MlKem768::generate(&mut rng);"
        )
    elif algo in {"ECDSA", "ED25519", "RSA-SIGN", "DSA"}:
        variant = "ML-DSA-65 (FIPS 204)"
        risk = (
            f"{algo} signatures can be forged once a Cryptographically Relevant Quantum Computer (CRQC) exists. "
            "Long-lived root certificates, firmware signing, and JWT/API signing keys should be prioritized."
        )
        guidance = (
            "Migrate digital signatures to NIST FIPS 204 ML-DSA-65 (`ml-dsa` or `pqcrypto-mldsa`), "
            "or FIPS 205 SLH-DSA (`fips205`) for conservative stateless hash-based root keys."
        )
        patch = (
            "// Cargo.toml: pqcrypto-mldsa = \"0.1\"\n"
            "use pqcrypto_mldsa::mldsa65;\n"
            "let (pk, sk) = mldsa65::keypair();"
        )
    elif algo in {"MD5", "SHA-1", "SHA1"}:
        variant = "SHA-256 / SHA-3-256 (FIPS 180-4 / FIPS 202)"
        risk = (
            f"{algo} is broken classically by practical collision attacks and loses further preimage margin "
            "under Grover's algorithm."
        )
        guidance = "Replace legacy MD5/SHA-1 hashing with SHA-256, SHA-3-256, or BLAKE3 (`sha2`, `sha3`, `blake3`)."
        patch = (
            "// Cargo.toml: sha2 = \"0.10\"\n"
            "use sha2::{Digest, Sha256};\n"
            "let digest = Sha256::digest(data);"
        )
    elif algo in {"DES", "3DES", "RC4", "DES/RC4"}:
        variant = "AES-256-GCM / ChaCha20-Poly1305"
        risk = (
            f"{algo} is classically broken and provides insufficient key security against Grover's search."
        )
        guidance = "Replace legacy symmetric ciphers with 256-bit AEAD (`aes-gcm` or `chacha20poly1305`)."
        patch = None
    else:
        variant = "ML-KEM-768 / ML-DSA-65"
        risk = f"{algo} may be vulnerable to quantum cryptanalysis depending on usage context."
        guidance = "Audit whether this primitive is used for key exchange (use ML-KEM) or signing (use ML-DSA)."
        patch = None

    if req.question:
        guidance = f"Regarding \"{req.question}\": {guidance}"

    return AnalyzeResponse(
        findingId=req.finding_id,
        modelName=reason_prefix,
        isFalsePositive=is_test,
        falsePositiveReason="Detected inside test/mock/example code context." if is_test else None,
        riskExplanation=risk,
        migrationGuidance=guidance,
        recommendedPqcVariant=variant,
        suggestedPatch=patch,
    )


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL)
    return json.loads(cleaned)


async def _call_gemini(req: AnalyzeRequest, api_key: str, model: str) -> AnalyzeResponse:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": build_user_prompt(req)}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(url, params={"key": api_key}, json=payload)
        resp.raise_for_status()
        data = resp.json()
    raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
    parsed = _extract_json(raw_text)
    return AnalyzeResponse(
        findingId=req.finding_id,
        modelName=f"gemini:{model}",
        isFalsePositive=bool(parsed.get("isFalsePositive", False)),
        falsePositiveReason=parsed.get("falsePositiveReason"),
        riskExplanation=parsed["riskExplanation"],
        migrationGuidance=parsed["migrationGuidance"],
        recommendedPqcVariant=parsed["recommendedPqcVariant"],
        suggestedPatch=parsed.get("suggestedPatch"),
    )


async def _call_openai_compatible(
    req: AnalyzeRequest, base_url: str, api_key: str, model: str, provider_label: str
) -> AnalyzeResponse:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(req)},
        ],
    }
    async with httpx.AsyncClient(timeout=45.0) as client:
        resp = await client.post(f"{base_url.rstrip('/')}/chat/completions", headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
    raw_text = data["choices"][0]["message"]["content"]
    parsed = _extract_json(raw_text)
    return AnalyzeResponse(
        findingId=req.finding_id,
        modelName=f"{provider_label}:{model}",
        isFalsePositive=bool(parsed.get("isFalsePositive", False)),
        falsePositiveReason=parsed.get("falsePositiveReason"),
        riskExplanation=parsed["riskExplanation"],
        migrationGuidance=parsed["migrationGuidance"],
        recommendedPqcVariant=parsed["recommendedPqcVariant"],
        suggestedPatch=parsed.get("suggestedPatch"),
    )


async def analyze_finding(req: AnalyzeRequest) -> AnalyzeResponse:
    provider = os.getenv("LLM_PROVIDER", "auto").lower()

    gemini_key = os.getenv("GEMINI_API_KEY", "")
    openai_key = os.getenv("OPENAI_API_KEY", "")
    ollama_url = os.getenv("OLLAMA_BASE_URL", "")

    try:
        if provider == "gemini" or (provider == "auto" and gemini_key):
            if not gemini_key:
                return _deterministic_fallback(req, "fallback(missing-gemini-key)")
            model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
            return await _call_gemini(req, gemini_key, model)

        if provider == "openai" or (provider == "auto" and openai_key):
            if not openai_key:
                return _deterministic_fallback(req, "fallback(missing-openai-key)")
            base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
            model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
            return await _call_openai_compatible(req, base_url, openai_key, model, "openai")

        if provider == "ollama" or (provider == "auto" and ollama_url):
            base_url = ollama_url or "http://localhost:11434/v1"
            model = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
            return await _call_openai_compatible(req, base_url, "", model, "ollama")
    except Exception as exc:
        return _deterministic_fallback(req, f"fallback({type(exc).__name__})")

    return _deterministic_fallback(req)
