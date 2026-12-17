-- V2__seed_pqc_mappings.sql
-- Seed NIST Post-Quantum Cryptography (FIPS 203 / 204 / 205) migration mappings

INSERT INTO pqc_mappings (
    vulnerable_algorithm,
    algorithm_family,
    quantum_threat,
    severity,
    nist_pqc_standard,
    recommended_replacement,
    rust_crate_suggestion,
    migration_notes
) VALUES
(
    'RSA',
    'Integer Factorization (Asymmetric Encryption / KEM)',
    'Shor''s algorithm breaks integer factorization in polynomial time; HNDL exposure for encrypted traffic.',
    'CRITICAL',
    'NIST FIPS 203 (ML-KEM)',
    'ML-KEM-768 (or X25519MLKEM768 hybrid)',
    'ml-kem / pqcrypto-mlkem',
    'Replace RSA key encapsulation and OAEP key transport with ML-KEM-768. Use hybrid X25519+ML-KEM-768 during transition.'
),
(
    'RSA-SIGN',
    'Integer Factorization (Digital Signature)',
    'Shor''s algorithm enables signature forgery once CRQCs are available.',
    'HIGH',
    'NIST FIPS 204 (ML-DSA)',
    'ML-DSA-65',
    'ml-dsa / pqcrypto-mldsa',
    'Replace RSASSA-PSS and PKCS#1 v1.5 signatures with ML-DSA-65 for general-purpose authentication and code signing.'
),
(
    'ECDSA',
    'Elliptic Curve Discrete Logarithm (Digital Signature)',
    'Shor''s algorithm solves ECDLP in polynomial time across P-256, P-384, and secp256k1.',
    'HIGH',
    'NIST FIPS 204 (ML-DSA)',
    'ML-DSA-44 or ML-DSA-65',
    'ml-dsa / pqcrypto-mldsa',
    'Migrate ECDSA signatures (p256, k256, ring::signature::ECDSA) to ML-DSA-65 or composite dual-signature schemes.'
),
(
    'ECDH',
    'Elliptic Curve Diffie-Hellman (Key Agreement)',
    'Shor''s algorithm breaks ECDH key exchange; vulnerable to Harvest-Now-Decrypt-Later (HNDL).',
    'CRITICAL',
    'NIST FIPS 203 (ML-KEM)',
    'ML-KEM-768 (hybrid X25519MLKEM768)',
    'ml-kem / pqcrypto-mlkem / x25519-dalek (hybrid)',
    'Replace ephemeral ECDH / X25519 key agreement with ML-KEM-768 or hybrid X25519+ML-KEM-768 for immediate HNDL protection.'
),
(
    'DH',
    'Finite-Field Diffie-Hellman (Key Agreement)',
    'Shor''s algorithm solves discrete logarithm in polynomial time; vulnerable to HNDL.',
    'CRITICAL',
    'NIST FIPS 203 (ML-KEM)',
    'ML-KEM-768 / ML-KEM-1024',
    'ml-kem / pqcrypto-mlkem',
    'Retire finite-field Diffie-Hellman key exchange in favor of ML-KEM-768.'
),
(
    'Ed25519',
    'Edwards-Curve Digital Signature (EdDSA)',
    'Shor''s algorithm solves Curve25519 discrete logarithm in polynomial time.',
    'HIGH',
    'NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)',
    'ML-DSA-44 or SLH-DSA-SHA2-128s',
    'ml-dsa / pqcrypto-mldsa / fips205',
    'Transition Ed25519 identities and artifact signatures to ML-DSA-44/65 or stateless hash-based SLH-DSA for long-lived roots.'
),
(
    'DSA',
    'Finite-Field Digital Signature Algorithm',
    'Broken by Shor''s algorithm and deprecated even classically.',
    'CRITICAL',
    'NIST FIPS 204 (ML-DSA)',
    'ML-DSA-65',
    'ml-dsa / pqcrypto-mldsa',
    'Immediately deprecate DSA and migrate signing workflows to ML-DSA-65.'
)
ON DUPLICATE KEY UPDATE
    nist_pqc_standard = VALUES(nist_pqc_standard),
    recommended_replacement = VALUES(recommended_replacement),
    rust_crate_suggestion = VALUES(rust_crate_suggestion),
    migration_notes = VALUES(migration_notes);
