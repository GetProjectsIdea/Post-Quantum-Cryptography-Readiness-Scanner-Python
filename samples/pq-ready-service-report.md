# Post-Quantum Cryptography Readiness Report

- **Scanned:** `examples/pq-ready-service` (4 files) at 2026-12-03T04:55:49+00:00
- **Readiness score:** **96/100 (grade A)**
- **Quantum-vulnerable:** 1 · **Deprecated today:** 0 · **Weakened:** 0 · **PQ-safe:** 8
- **Post-quantum signals found:** HYBRID-KEX, ML-DSA, ML-KEM, SHA-384, TLS1.3

## Migration plan (do these in order)

| Step | Algorithm | Status | Severity | Uses | Replace with |
|---|---|---|---|---|---|
| 1 | X25519 | vulnerable | medium | 1 | Hybrid X25519MLKEM768 (keeps X25519 and adds ML-KEM) |

## Cryptographic inventory (CBOM)

| Severity | Algorithm | Size | File:line | Detector | Evidence |
|---|---|---|---|---|---|
| medium | X25519 |  | `nginx.conf:4` | config-tls | `ssl_ecdh_curve X25519MLKEM768:X25519;` |
| info | ML-KEM |  | `kem_demo.py:8` | python-ast | `with oqs.KeyEncapsulation("ML-KEM-768") as server:` |
| info | ML-KEM |  | `kem_demo.py:10` | python-ast | `with oqs.KeyEncapsulation("ML-KEM-768") as client:` |
| info | ML-DSA |  | `kem_demo.py:17` | python-ast | `with oqs.Signature("ML-DSA-65") as signer:` |
| info | SHA-384 |  | `kem_demo.py:23` | python-ast | `return hashlib.sha384(data).hexdigest()` |
| info | TLS1.3 |  | `nginx.conf:3` | config-tls | `ssl_protocols TLSv1.3;` |
| info | HYBRID-KEX |  | `nginx.conf:4` | config-tls | `ssl_ecdh_curve X25519MLKEM768:X25519;` |
| info | ML-KEM |  | `requirements.txt:1` | dependency | `liboqs-python==0.12.0` |
| info | HYBRID-KEX |  | `sshd_config:1` | config-ssh | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` |

> Defensive inventory only. Nothing was modified, and private key contents are never printed.
