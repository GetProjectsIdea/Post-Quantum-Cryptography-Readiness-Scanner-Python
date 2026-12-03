"""Inspect the TLS handshake of a server YOU own or administer (one normal connection, no attacks).

Reports the negotiated protocol and cipher, the key-exchange group when Python exposes it, and the
certificate's public-key algorithm, size and signature hash.
"""
from __future__ import annotations

import socket
import ssl

from cryptography import x509

from .detectors.keys import SIG_HASH, _pub_alg
from .models import Finding

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConsentRequired(RuntimeError):
    pass


def parse_target(target: str) -> tuple[str, int]:
    target = target.removeprefix("https://").split("/", 1)[0]
    if target.startswith("["):
        host, _, port = target[1:].partition("]")
        return host, int(port.lstrip(":") or 443)
    host, _, port = target.partition(":")
    return host, int(port or 443)


def probe(target: str, owned: bool = False, verify: bool = True, timeout: float = 8.0,
          cafile: str | None = None) -> dict:
    host, port = parse_target(target)
    if host not in LOCAL_HOSTS and not owned:
        raise ConsentRequired("Only probe servers you own or administer. Re-run with --i-own-this-host.")
    ctx = ssl.create_default_context(cafile=cafile)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
            info = {"target": f"{host}:{port}", "protocol": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "group": tls.group() if hasattr(tls, "group") else None}
    cert = x509.load_der_x509_certificate(der)
    alg, size = _pub_alg(cert.public_key())
    h = cert.signature_hash_algorithm
    info.update(cert_key_algorithm=alg, cert_key_size=size, cert_signature_hash=h.name if h else None,
                cert_subject=cert.subject.rfc4514_string(), cert_not_after=cert.not_valid_after_utc.date().isoformat())
    return info


def findings_from_probe(info: dict) -> list[Finding]:
    where = f"tls://{info['target']}"
    out = []
    proto = (info.get("protocol") or "").replace("TLSv", "TLS")
    if proto in ("TLS1", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"):
        out.append(Finding("TLS1.0" if proto == "TLS1" else proto, where, 0, "tls-probe", f"protocol {info['protocol']}"))
    group = (info.get("group") or "").lower()
    if "mlkem" in group:
        out.append(Finding("HYBRID-KEX", where, 0, "tls-probe", f"group {info['group']}"))
    elif "x25519" in group:
        out.append(Finding("X25519", where, 0, "tls-probe", f"group {info['group']}"))
    elif group:
        out.append(Finding("ECDH", where, 0, "tls-probe", f"group {info['group']}"))
    if info.get("cert_key_algorithm") in ("RSA", "ECDSA", "EdDSA", "DSA"):
        out.append(Finding(info["cert_key_algorithm"], where, 0, "tls-probe",
                           f"certificate key {info['cert_key_algorithm']} {info.get('cert_key_size') or ''}".strip(),
                           info.get("cert_key_size")))
    if info.get("cert_signature_hash") in SIG_HASH:
        out.append(Finding(SIG_HASH[info["cert_signature_hash"]], where, 0, "tls-probe",
                           f"certificate signed with {info['cert_signature_hash']}"))
    return out
