-- V4__add_weak_hash_cipher_mappings.sql
-- Add weak hash and broken classical cipher mappings alongside PQC rules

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
    'MD5',
    'Cryptographic Hash Function (128-bit)',
    'Broken classically by collision attacks; Grover''s algorithm reduces preimage security to 64 bits.',
    'HIGH',
    'NIST FIPS 180-4 / FIPS 202 (SHA-256 / SHA-3)',
    'SHA-256, SHA-3-256, or BLAKE3',
    'sha2 / sha3 / blake3',
    'Replace MD5 digests immediately for integrity, token generation, or signature hashing.'
),
(
    'SHA-1',
    'Cryptographic Hash Function (160-bit)',
    'Practically broken by SHAttered prefix collisions; Grover''s algorithm halves preimage margin to 80 bits.',
    'HIGH',
    'NIST FIPS 180-4 / FIPS 202 (SHA-256 / SHA-3)',
    'SHA-256 or SHA-3-256',
    'sha2 / sha3',
    'Migrate SHA-1 certificate/HMAC/checksum usage to SHA-256 or SHA-3-256.'
),
(
    'DES/RC4',
    'Legacy Symmetric Cipher',
    'Broken classically (56-bit DES / biased RC4 keystream) and further weakened by Grover''s algorithm.',
    'CRITICAL',
    'NIST SP 800-38D (AES-256-GCM)',
    'AES-256-GCM or ChaCha20-Poly1305',
    'aes-gcm / chacha20poly1305',
    'Retire DES, 3DES, and RC4 immediately in favor of 256-bit AEAD ciphers.'
)
ON DUPLICATE KEY UPDATE
    nist_pqc_standard = VALUES(nist_pqc_standard),
    recommended_replacement = VALUES(recommended_replacement),
    rust_crate_suggestion = VALUES(rust_crate_suggestion),
    migration_notes = VALUES(migration_notes);
