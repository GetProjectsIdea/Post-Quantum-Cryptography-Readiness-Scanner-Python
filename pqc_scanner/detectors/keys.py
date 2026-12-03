"""Key-material detector: PEM certificates, public keys, private keys and OpenSSH keys.

Certificates and public keys are parsed with the ``cryptography`` package to report the
real algorithm and key size. Private keys are never loaded or decrypted: the detector only
reads the PEM header and, for unencrypted PKCS#8, the algorithm OID. Key bytes are never
written to any report.
"""
from __future__ import annotations

import base64
import datetime as dt
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from ..models import Finding

PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.S)
SSH_PUB_RE = re.compile(r"^(?:[^\s]+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d{3}|"
                        r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]{40,})",
                        re.M)
PRIVATE_HEADERS = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECDSA", "DSA PRIVATE KEY": "DSA",
                   "OPENSSH PRIVATE KEY": None, "PRIVATE KEY": None, "ENCRYPTED PRIVATE KEY": None}
# DER-encoded algorithm OIDs as they appear inside PKCS#8 / SPKI structures.
OIDS = {
    bytes.fromhex("2a864886f70d010101"): "RSA",       # 1.2.840.113549.1.1.1
    bytes.fromhex("2a8648ce3d0201"): "ECDSA",         # 1.2.840.10045.2.1
    bytes.fromhex("2b6570"): "EdDSA",                 # 1.3.101.112 Ed25519
    bytes.fromhex("2b6571"): "EdDSA",                 # 1.3.101.113 Ed448
    bytes.fromhex("2b656e"): "X25519",                # 1.3.101.110
    bytes.fromhex("2a8648ce380401"): "DSA",           # 1.2.840.10040.4.1
    bytes.fromhex("2a864886f70d010301"): "DH",        # 1.2.840.113549.1.3.1
    bytes.fromhex("608648016503040401"): "ML-KEM",    # 2.16.840.1.101.3.4.4.1 ML-KEM-512
    bytes.fromhex("608648016503040402"): "ML-KEM",
    bytes.fromhex("608648016503040403"): "ML-KEM",
    bytes.fromhex("608648016503040311"): "ML-DSA",    # 2.16.840.1.101.3.4.3.17 ML-DSA-44
    bytes.fromhex("608648016503040312"): "ML-DSA",
    bytes.fromhex("608648016503040313"): "ML-DSA",
}
SIG_HASH = {"md5": "MD5", "sha1": "SHA-1"}


def _oid_alg(der: bytes) -> str | None:
    head = der[:64]
    for oid, alg in OIDS.items():
        if bytes([0x06, len(oid)]) + oid in head:
            return alg
    return None


def _pub_alg(key) -> tuple[str, int | None]:
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.key_size
    if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return "EdDSA", None
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return "UNKNOWN", None


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _cert(rel, n, der, out):
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        alg = _oid_alg(der)
        if alg:
            out.append(Finding(alg, rel, n, "certificate", "certificate (unparsed)", confidence="medium"))
        return
    try:
        alg, size = _pub_alg(cert.public_key())
    except Exception:  # noqa: BLE001 - unsupported key types (for example ML-DSA on old OpenSSL)
        alg, size = _oid_alg(der) or "UNKNOWN", None
    try:
        subject = cert.subject.rfc4514_string()
    except ValueError:
        subject = "?"
    not_after = cert.not_valid_after_utc
    extra = {"subject": subject[:100], "not_after": not_after.date().isoformat(),
             "expired": not_after < dt.datetime.now(dt.timezone.utc)}
    if alg != "UNKNOWN":
        out.append(Finding(alg, rel, n, "certificate", f"certificate {subject[:60]}", size, extra=extra))
    h = cert.signature_hash_algorithm
    if h is not None and h.name in SIG_HASH:
        out.append(Finding(SIG_HASH[h.name], rel, n, "certificate", f"certificate signed with {h.name}",
                           extra={"subject": subject[:100]}))


def scan_key_material(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    if "-----BEGIN" in text:
        for m in PEM_RE.finditer(text):
            label, body, n = m.group(1), m.group(2), _line_of(text, m.start())
            try:
                der = base64.b64decode("".join(ln for ln in body.splitlines() if ":" not in ln), validate=False)
            except ValueError:
                der = b""
            if label == "CERTIFICATE":
                _cert(rel, n, der, out)
            elif label == "PUBLIC KEY":
                try:
                    alg, size = _pub_alg(serialization.load_der_public_key(der))
                except Exception:  # noqa: BLE001
                    alg, size = _oid_alg(der) or "UNKNOWN", None
                if alg != "UNKNOWN":
                    out.append(Finding(alg, rel, n, "public-key", f"-----BEGIN {label}-----", size))
            elif label == "RSA PUBLIC KEY":
                out.append(Finding("RSA", rel, n, "public-key", f"-----BEGIN {label}-----"))
            elif label in PRIVATE_HEADERS:
                alg = PRIVATE_HEADERS[label]
                if alg is None and label == "PRIVATE KEY":
                    alg = _oid_alg(der)
                out.append(Finding("PRIVATE-KEY-FILE", rel, n, "private-key", f"-----BEGIN {label}-----",
                                   extra={"key_algorithm": alg or "unknown (encrypted or OpenSSH format)"}))
                if alg:
                    out.append(Finding(alg, rel, n, "private-key", f"-----BEGIN {label}-----"))
    for m in SSH_PUB_RE.finditer(text):
        kind = m.group(1)
        alg = ("RSA" if "rsa" in kind else "DSA" if "dss" in kind else "ECDSA" if "ecdsa" in kind else "EdDSA")
        size = None
        if alg == "RSA":
            try:
                size = serialization.load_ssh_public_key(f"{kind} {m.group(2)}".encode()).key_size
            except Exception:  # noqa: BLE001 - malformed key, report without a size
                size = None
        out.append(Finding(alg, rel, _line_of(text, m.start()), "ssh-public-key", kind, size))
    return out
