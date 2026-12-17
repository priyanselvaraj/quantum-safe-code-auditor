from __future__ import annotations

from .models import AnalyzeRequest

SYSTEM_PROMPT = """You are a senior applied cryptographer and Rust security engineer specializing in Post-Quantum Cryptography (PQC) migrations under NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).

Analyze a static-analysis finding from a Rust codebase and return ONLY valid JSON with these exact keys:
{
  "isFalsePositive": boolean,
  "falsePositiveReason": string or null,
  "riskExplanation": string,
  "migrationGuidance": string,
  "recommendedPqcVariant": string,
  "suggestedPatch": string or null
}

Guidelines:
- Check whether the snippet is in a test/mock/benchmark/comment or non-cryptographic identifier (false positive).
- Explain Harvest-Now-Decrypt-Later (HNDL) urgency for key exchange / encryption (RSA KEM, ECDH, X25519, DH) vs signature forgery timelines (ECDSA, Ed25519, RSA-SIGN, DSA).
- Recommend concrete NIST PQC standards and Rust crates (`ml-kem`, `ml-dsa`, `slh-dsa`, `pqcrypto-mlkem`, `pqcrypto-mldsa`, or hybrid X25519+ML-KEM-768 via `rustls-post-quantum` / `aws-lc-rs`).
- Answer any user question directly inside `migrationGuidance`.
"""


def build_user_prompt(req: AnalyzeRequest) -> str:
    parts = [
        f"Rule ID: {req.rule_id}",
        f"Detected Algorithm: {req.algorithm} ({req.category})",
        f"Severity: {req.severity}",
        f"Location: {req.file_path}:{req.start_line}",
        f"Code Snippet:\n```rust\n{req.code_snippet}\n```",
    ]
    if req.surrounding_context:
        parts.append(f"Surrounding Context:\n```rust\n{req.surrounding_context}\n```")
    if req.question:
        parts.append(f"Specific Question: {req.question}")
    return "\n\n".join(parts)
