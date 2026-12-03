"""Dependency detector: crypto libraries declared in requirements, pyproject, package.json, go.mod."""
from __future__ import annotations

import json
import re

from ..models import Finding

# package name (lower-case) -> (algorithm, confidence)
PY_PACKAGES = {
    "rsa": ("RSA", "high"), "ecdsa": ("ECDSA", "high"), "pycrypto": ("RSA", "medium"),
    "pycryptodome": ("RSA", "low"), "pycryptodomex": ("RSA", "low"), "python-jose": ("RSA", "low"),
    "pyjwt": ("RSA", "low"), "paramiko": ("RSA", "low"), "pynacl": ("EdDSA", "medium"),
    "liboqs-python": ("ML-KEM", "high"), "oqs": ("ML-KEM", "high"), "pqcrypto": ("ML-KEM", "high"),
    "kyber-py": ("ML-KEM", "high"), "dilithium-py": ("ML-DSA", "high"), "mlkem": ("ML-KEM", "high"),
}
NPM_PACKAGES = {
    "node-rsa": ("RSA", "high"), "jsrsasign": ("RSA", "high"), "node-forge": ("RSA", "medium"),
    "elliptic": ("ECDSA", "high"), "jsonwebtoken": ("RSA", "low"), "tweetnacl": ("EdDSA", "medium"),
    "crypto-js": ("MD5", "low"), "md5": ("MD5", "high"), "sha1": ("SHA-1", "high"),
    "@noble/post-quantum": ("ML-KEM", "high"), "mlkem": ("ML-KEM", "high"),
    "crystals-kyber": ("ML-KEM", "high"),
}
GO_MODULES = {
    "github.com/cloudflare/circl": ("ML-KEM", "high"),
    "github.com/open-quantum-safe/liboqs-go": ("ML-KEM", "high"),
}
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*([<>=!~].*)?$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _hit(table, name, rel, n, line, out, version=""):
    key = _norm(name) if table is not NPM_PACKAGES else name.lower()
    if key in table:
        alg, conf = table[key]
        out.append(Finding(alg, rel, n, "dependency", line, confidence=conf,
                           extra={"package": name, "version": (version or "").strip()}))


def scan_dependencies(rel: str, text: str) -> list[Finding]:
    name = rel.rsplit("/", 1)[-1].lower()
    out: list[Finding] = []
    lines = text.splitlines()
    if name.startswith("requirements") and name.endswith(".txt"):
        for n, line in enumerate(lines, 1):
            s = line.split("#", 1)[0].strip()
            m = REQ_LINE.match(s) if s and not s.startswith("-") else None
            if m:
                _hit(PY_PACKAGES, m.group(1), rel, n, line, out, m.group(2) or "")
    elif name == "pyproject.toml":
        in_deps = False
        for n, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith("["):
                in_deps = "dependencies" in s or s in ("[project]",)
            if "dependencies" in s and "=" in s:
                in_deps = True
            for m in re.finditer(r'"([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*([<>=!~][^"]*)?"', s):
                if in_deps:
                    _hit(PY_PACKAGES, m.group(1), rel, n, line, out, m.group(2) or "")
    elif name == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return []
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for pkg, ver in (data.get(section) or {}).items():
                n = next((i for i, ln in enumerate(lines, 1) if f'"{pkg}"' in ln), 1)
                _hit(NPM_PACKAGES, pkg, rel, n, lines[n - 1] if lines else pkg, out, str(ver))
    elif name == "go.mod":
        for n, line in enumerate(lines, 1):
            for mod, (alg, conf) in GO_MODULES.items():
                if mod in line:
                    out.append(Finding(alg, rel, n, "dependency", line, confidence=conf,
                                       extra={"package": mod}))
    return out
