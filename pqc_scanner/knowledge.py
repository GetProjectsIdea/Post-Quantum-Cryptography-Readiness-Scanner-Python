"""Algorithm knowledge base: how each algorithm fares against a quantum attacker.

Status values
-------------
* ``vulnerable``  - broken by Shor's algorithm on a large quantum computer (RSA, ECC, DH, DSA).
* ``deprecated``  - already weak today, quantum or not (MD5, SHA-1, 3DES, RC4, TLS 1.0/1.1).
* ``weakened``    - Grover's algorithm halves the effective strength; use bigger parameters.
* ``pq-safe``     - post-quantum or quantum-resistant at current parameters.

References: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547
(transition timeline) and NSA CNSA 2.0.
"""
from __future__ import annotations

from dataclasses import dataclass

VULNERABLE = "vulnerable"
DEPRECATED = "deprecated"
WEAKENED = "weakened"
PQ_SAFE = "pq-safe"

STATUSES = (VULNERABLE, DEPRECATED, WEAKENED, PQ_SAFE)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Algorithm:
    name: str
    family: str  # key-exchange, signature, encryption, hash, symmetric, protocol
    status: str
    severity: str
    replacement: str
    note: str = ""


_KEM = "ML-KEM-768 (FIPS 203), or hybrid X25519MLKEM768 in TLS 1.3; ML-KEM-1024 for CNSA 2.0"
_SIG = "ML-DSA-65 (FIPS 204); ML-DSA-87 for CNSA 2.0; SLH-DSA (FIPS 205) or LMS/XMSS for firmware signing"

ALGORITHMS: dict[str, Algorithm] = {
    # Public-key algorithms broken by Shor's algorithm
    "RSA": Algorithm("RSA", "encryption/signature", VULNERABLE, "high",
                     f"Key transport: {_KEM}. Signatures: {_SIG}",
                     "Factoring is solved by Shor's algorithm. NIST IR 8547 deprecates RSA-2048 after 2030."),
    "ECDSA": Algorithm("ECDSA", "signature", VULNERABLE, "high", _SIG,
                       "Elliptic-curve discrete log is solved by Shor's algorithm."),
    "ECDH": Algorithm("ECDH", "key-exchange", VULNERABLE, "high", _KEM,
                      "Harvest-now-decrypt-later: recorded traffic can be decrypted later."),
    "EdDSA": Algorithm("EdDSA", "signature", VULNERABLE, "medium", _SIG,
                       "Ed25519/Ed448 are modern and safe classically, but still elliptic-curve."),
    "X25519": Algorithm("X25519", "key-exchange", VULNERABLE, "medium",
                        "Hybrid X25519MLKEM768 (keeps X25519 and adds ML-KEM)",
                        "Fine classically; pair it with ML-KEM in a hybrid key exchange."),
    "DH": Algorithm("DH", "key-exchange", VULNERABLE, "high", _KEM,
                    "Finite-field Diffie-Hellman is solved by Shor's algorithm."),
    "DSA": Algorithm("DSA", "signature", VULNERABLE, "high", _SIG,
                     "Already removed from FIPS 186-5 for new signatures."),
    # Classically weak today
    "MD5": Algorithm("MD5", "hash", DEPRECATED, "high", "SHA-256 or SHA-384 (SHA3-256 also fine)",
                     "Collisions are practical today, no quantum computer needed."),
    "SHA-1": Algorithm("SHA-1", "hash", DEPRECATED, "medium", "SHA-256 or SHA-384",
                       "Practical collisions since 2017 (SHAttered)."),
    "3DES": Algorithm("3DES", "symmetric", DEPRECATED, "medium", "AES-256-GCM",
                      "64-bit block size; disallowed by NIST after 2023."),
    "RC4": Algorithm("RC4", "symmetric", DEPRECATED, "high", "AES-256-GCM or ChaCha20-Poly1305",
                     "Biased keystream; banned in TLS by RFC 7465."),
    "DES": Algorithm("DES", "symmetric", DEPRECATED, "high", "AES-256-GCM", "56-bit key."),
    "TLS1.0": Algorithm("TLS1.0", "protocol", DEPRECATED, "high", "TLS 1.3",
                        "Deprecated by RFC 8996."),
    "TLS1.1": Algorithm("TLS1.1", "protocol", DEPRECATED, "high", "TLS 1.3",
                        "Deprecated by RFC 8996."),
    "TLS1.2": Algorithm("TLS1.2", "protocol", WEAKENED, "low", "TLS 1.3 with post-quantum hybrid groups",
                        "Post-quantum key exchange is only standardised for TLS 1.3."),
    # Grover only halves the strength
    "AES-128": Algorithm("AES-128", "symmetric", WEAKENED, "low", "AES-256",
                         "Grover's algorithm reduces it to roughly 64-bit strength in theory."),
    "SHA-224": Algorithm("SHA-224", "hash", WEAKENED, "low", "SHA-384", ""),
    "SHA-256": Algorithm("SHA-256", "hash", PQ_SAFE, "info", "SHA-384 for CNSA 2.0",
                         "Acceptable; CNSA 2.0 asks for SHA-384 or SHA-512."),
    "HMAC-SHA256": Algorithm("HMAC-SHA256", "symmetric", PQ_SAFE, "info", "-",
                             "Symmetric MACs are not broken by Shor's algorithm."),
    # Already quantum-resistant
    "AES-256": Algorithm("AES-256", "symmetric", PQ_SAFE, "info", "-", "CNSA 2.0 approved."),
    "ChaCha20": Algorithm("ChaCha20", "symmetric", PQ_SAFE, "info", "-", "256-bit key."),
    "SHA-384": Algorithm("SHA-384", "hash", PQ_SAFE, "info", "-", "CNSA 2.0 approved."),
    "SHA-512": Algorithm("SHA-512", "hash", PQ_SAFE, "info", "-", "CNSA 2.0 approved."),
    "SHA3": Algorithm("SHA3", "hash", PQ_SAFE, "info", "-", ""),
    "ML-KEM": Algorithm("ML-KEM", "key-exchange", PQ_SAFE, "info", "-",
                        "FIPS 203 (formerly Kyber). Keep crypto-agility so you can swap parameters later."),
    "ML-DSA": Algorithm("ML-DSA", "signature", PQ_SAFE, "info", "-",
                        "FIPS 204 (formerly Dilithium)."),
    "SLH-DSA": Algorithm("SLH-DSA", "signature", PQ_SAFE, "info", "-",
                         "FIPS 205 (formerly SPHINCS+), hash-based and conservative."),
    "LMS/XMSS": Algorithm("LMS/XMSS", "signature", PQ_SAFE, "info", "-",
                          "Stateful hash-based signatures for firmware (NIST SP 800-208)."),
    "HYBRID-KEX": Algorithm("HYBRID-KEX", "key-exchange", PQ_SAFE, "info", "-",
                            "Hybrid classical + ML-KEM key exchange (for example X25519MLKEM768)."),
    "TLS1.3": Algorithm("TLS1.3", "protocol", PQ_SAFE, "info", "-",
                        "Enable post-quantum hybrid groups where your server supports them."),
}

# Hygiene findings that are not algorithms but still matter for an inventory.
PRIVATE_KEY_IN_REPO = Algorithm(
    "PRIVATE-KEY-FILE", "key-material", VULNERABLE, "critical",
    "Remove it from the repo, rotate the key and load keys from a secrets manager",
    "A private key is stored inside the scanned folder. Its contents are never printed.")


def lookup(name: str) -> Algorithm:
    """Return the knowledge-base entry for ``name`` (raises KeyError if unknown)."""
    if name == PRIVATE_KEY_IN_REPO.name:
        return PRIVATE_KEY_IN_REPO
    return ALGORITHMS[name]


def rsa_size_note(bits: int | None) -> str:
    if not bits:
        return ""
    if bits < 2048:
        return f"RSA-{bits} is already below the classical minimum of 2048 bits."
    return f"RSA-{bits}: classically fine, but every RSA size falls to Shor's algorithm."
