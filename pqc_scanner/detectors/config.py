"""Configuration detector: TLS (nginx/Apache/HAProxy), OpenSSH and JWT/crypto settings."""
from __future__ import annotations

import re

from ..models import Finding

IGNORE_MARK = "pqc-scan: ignore"
CONFIG_SUFFIXES = {".conf", ".cfg", ".ini", ".yml", ".yaml", ".json", ".toml", ".env", ".properties",
                   ".xml", ".tf"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "dockerfile"}

# OpenSSH names. sntrup761x25519 and mlkem768x25519 are post-quantum hybrids.
SSH_KEX = {
    "mlkem768x25519-sha256": "HYBRID-KEX", "sntrup761x25519-sha512": "HYBRID-KEX",
    "sntrup761x25519-sha512@openssh.com": "HYBRID-KEX",
    "curve25519-sha256": "X25519", "curve25519-sha256@libssh.org": "X25519",
    "ecdh-sha2-nistp256": "ECDH", "ecdh-sha2-nistp384": "ECDH", "ecdh-sha2-nistp521": "ECDH",
    "diffie-hellman-group14-sha256": "DH", "diffie-hellman-group16-sha512": "DH",
    "diffie-hellman-group18-sha512": "DH", "diffie-hellman-group-exchange-sha256": "DH",
    "diffie-hellman-group1-sha1": "DH", "diffie-hellman-group14-sha1": "DH",
}
SSH_HOSTKEY = {"ssh-rsa": "RSA", "rsa-sha2-256": "RSA", "rsa-sha2-512": "RSA", "ssh-dss": "DSA",
               "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ssh-ed25519": "EdDSA"}

TLS_PROTOCOL_RE = re.compile(r"\b(?:ssl_protocols|SSLProtocol|ssl-min-ver|min_version|minimum_tls_version|"
                             r"tls_min_version|ssl-default-bind-options)\b(.*)", re.I)
TLS_VERSION_RE = re.compile(r"(?<![\w.])(tls\s?v?)?(1(?:[._]([0-3]))?)(?![\w.])", re.I)
GROUPS_RE = re.compile(r"\b(?:ssl_ecdh_curve|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+Curves|"
                       r"SSLOpenSSLConfCmd\s+Groups|groups|curves)\b\s*[:=]?\s*(.+)", re.I)
CIPHERS_RE = re.compile(r"\b(?:ssl_ciphers|SSLCipherSuite|ciphers?)\b\s*[:=]?\s*(.+)", re.I)
JWT_RE = re.compile(r"""(?<![a-z])(?:alg|algorithm|jwt[_-]?alg(?:orithm)?|signing[_-]?alg(?:orithm)?)['"]?\s*[:=]\s*['"]?((?:RS|PS|ES)\d{3}|EdDSA)\b""", re.I)
KEY_TYPE_RE = re.compile(r"""\b(?:key[_-]?type|key[_-]?algorithm|kty)\b['"]?\s*[:=]\s*['"]?(RSA|EC|ECDSA|OKP)\b""", re.I)
KEY_SIZE_RE = re.compile(r"""(?:rsa[_-]?)?(?:key[_-]?size|bits|key[_-]?length)['"]?\s*[:=]\s*['"]?(\d{3,5})""", re.I)


def _is_config(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    if name in CONFIG_NAMES or name.startswith(".env"):
        return True
    return "." in name and "." + name.rsplit(".", 1)[-1] in CONFIG_SUFFIXES


def _tls_groups(rel: str, n: int, line: str, value: str) -> list[Finding]:
    out = []
    v = value.lower()
    if "mlkem" in v or "kyber" in v:
        out.append(Finding("HYBRID-KEX", rel, n, "config-tls", line))
    for token, alg in (("x25519", "X25519"), ("prime256v1", "ECDH"), ("secp256r1", "ECDH"),
                       ("secp384r1", "ECDH"), ("p-256", "ECDH"), ("p-384", "ECDH"), ("ffdhe", "DH")):
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", v):
            out.append(Finding(alg, rel, n, "config-tls", line))
            break
    return out


def scan_config(rel: str, text: str) -> list[Finding]:
    if not _is_config(rel):
        return []
    out: list[Finding] = []
    name = rel.rsplit("/", 1)[-1].lower()
    is_ssh = name in ("sshd_config", "ssh_config") or "ssh" in name
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";")) or IGNORE_MARK in line:
            continue
        low = line.lower()
        if is_ssh and low.startswith(("kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
                                       "pubkeyacceptedkeytypes", "hostkey ")):
            vals = re.split(r"[\s,]+", line.split(None, 1)[1] if " " in line else "")
            table = SSH_KEX if low.startswith("kexalgorithms") else SSH_HOSTKEY
            found = []
            for v in vals:
                v = v.lstrip("+-^")
                if low.startswith("hostkey "):
                    alg = ("RSA" if "rsa" in v else "ECDSA" if "ecdsa" in v else "EdDSA" if "ed25519" in v
                           else "DSA" if "dsa" in v else None)
                else:
                    alg = table.get(v)
                if alg and alg not in found:
                    found.append(alg)
                    out.append(Finding(alg, rel, n, "config-ssh", line, extra={"value": v}))
            continue
        m = TLS_PROTOCOL_RE.search(line)
        if m:
            versions = set()
            for prefix, _full, minor in TLS_VERSION_RE.findall(m.group(1)):
                if minor or prefix:
                    versions.add(f"1.{minor or '0'}")
            if "sslv3" in m.group(1).lower():
                out.append(Finding("TLS1.0", rel, n, "config-tls", line, extra={"value": "SSLv3"}))
            for v in sorted(versions):
                out.append(Finding(f"TLS{v}", rel, n, "config-tls", line))
            continue
        m = GROUPS_RE.search(line)
        if m and not low.startswith(("ssl_ciphers", "sslciphersuite")):
            out.extend(_tls_groups(rel, n, line, m.group(1)))
            continue
        m = CIPHERS_RE.search(line)
        if m and (":" in m.group(1) or "-" in m.group(1)):
            tokens = [t.strip().strip("'\";") for t in re.split(r"[:\s,]+", m.group(1).upper()) if t.strip()]
            active = [t for t in tokens if not t.startswith(("!", "-"))]
            if any("RC4" in t for t in active):
                out.append(Finding("RC4", rel, n, "config-tls", line))
            if any("3DES" in t or "DES-CBC3" in t for t in active):
                out.append(Finding("3DES", rel, n, "config-tls", line))
            if any(t.startswith(("ECDHE", "EECDH")) for t in active):
                out.append(Finding("ECDH", rel, n, "config-tls", line, confidence="medium"))
            if any(t.startswith(("DHE-", "EDH-")) or t in ("DHE", "EDH") for t in active):
                out.append(Finding("DH", rel, n, "config-tls", line, confidence="medium"))
            continue
        m = JWT_RE.search(line)
        if m:
            alg = {"RS": "RSA", "PS": "RSA", "ES": "ECDSA", "ED": "EdDSA"}[m.group(1)[:2].upper()]
            out.append(Finding(alg, rel, n, "config-jwt", line, extra={"jwt_alg": m.group(1)}))
            continue
        m = KEY_TYPE_RE.search(line)
        if m:
            alg = {"RSA": "RSA", "EC": "ECDSA", "ECDSA": "ECDSA", "OKP": "EdDSA"}[m.group(1).upper()]
            out.append(Finding(alg, rel, n, "config-key", line, confidence="medium"))
            continue
        m = KEY_SIZE_RE.search(line)
        if m and "rsa" in low:
            out.append(Finding("RSA", rel, n, "config-key", line, int(m.group(1)), "medium"))
    return out
