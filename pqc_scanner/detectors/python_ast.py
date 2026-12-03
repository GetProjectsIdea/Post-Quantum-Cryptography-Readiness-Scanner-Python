"""Python detector based on the ``ast`` module (no code is ever executed).

It resolves import aliases, so ``from cryptography.hazmat.primitives.asymmetric import rsa as r``
followed by ``r.generate_private_key(...)`` is still reported as RSA with its key size.
"""
from __future__ import annotations

import ast

from ..models import Finding

IGNORE_MARK = "pqc-scan: ignore"

# (dotted-name prefix, algorithm). The longest matching prefix wins.
CALL_RULES: list[tuple[str, str]] = [
    ("cryptography.hazmat.primitives.asymmetric.rsa", "RSA"),
    ("cryptography.hazmat.primitives.asymmetric.ec.ECDH", "ECDH"),
    ("cryptography.hazmat.primitives.asymmetric.ec.ECDSA", "ECDSA"),
    ("cryptography.hazmat.primitives.asymmetric.ec", "ECDSA"),
    ("cryptography.hazmat.primitives.asymmetric.dh", "DH"),
    ("cryptography.hazmat.primitives.asymmetric.padding.OAEP", "RSA"),
    ("cryptography.hazmat.primitives.asymmetric.padding.PSS", "RSA"),
    ("cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15", "RSA"),
    ("cryptography.hazmat.primitives.asymmetric.dsa", "DSA"),
    ("cryptography.hazmat.primitives.asymmetric.ed25519", "EdDSA"),
    ("cryptography.hazmat.primitives.asymmetric.ed448", "EdDSA"),
    ("cryptography.hazmat.primitives.asymmetric.x25519", "X25519"),
    ("cryptography.hazmat.primitives.asymmetric.x448", "X25519"),
    ("cryptography.hazmat.primitives.ciphers.algorithms.TripleDES", "3DES"),
    ("cryptography.hazmat.primitives.ciphers.algorithms.ARC4", "RC4"),
    ("cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES", "3DES"),
    ("cryptography.hazmat.decrepit.ciphers.algorithms.ARC4", "RC4"),
    ("cryptography.hazmat.primitives.hashes.MD5", "MD5"),
    ("cryptography.hazmat.primitives.hashes.SHA1", "SHA-1"),
    ("cryptography.hazmat.primitives.hashes.SHA384", "SHA-384"),
    ("cryptography.hazmat.primitives.hashes.SHA512", "SHA-512"),
    ("Crypto.PublicKey.RSA", "RSA"), ("Cryptodome.PublicKey.RSA", "RSA"),
    ("Crypto.PublicKey.ECC", "ECDSA"), ("Cryptodome.PublicKey.ECC", "ECDSA"),
    ("Crypto.PublicKey.DSA", "DSA"), ("Cryptodome.PublicKey.DSA", "DSA"),
    ("Crypto.Cipher.DES3", "3DES"), ("Cryptodome.Cipher.DES3", "3DES"),
    ("Crypto.Cipher.DES", "DES"), ("Cryptodome.Cipher.DES", "DES"),
    ("Crypto.Cipher.ARC4", "RC4"), ("Cryptodome.Cipher.ARC4", "RC4"),
    ("Crypto.Cipher.PKCS1_OAEP", "RSA"), ("Cryptodome.Cipher.PKCS1_OAEP", "RSA"),
    ("Crypto.Hash.MD5", "MD5"), ("Crypto.Hash.SHA1", "SHA-1"),
    ("rsa.newkeys", "RSA"), ("rsa.encrypt", "RSA"), ("rsa.sign", "RSA"),
    ("ecdsa.SigningKey", "ECDSA"), ("ecdsa.VerifyingKey", "ECDSA"),
    ("paramiko.RSAKey", "RSA"), ("paramiko.ECDSAKey", "ECDSA"), ("paramiko.DSSKey", "DSA"),
    ("paramiko.Ed25519Key", "EdDSA"),
    ("nacl.signing", "EdDSA"), ("nacl.public", "X25519"),
    ("hashlib.md5", "MD5"), ("hashlib.sha1", "SHA-1"),
    ("hashlib.sha384", "SHA-384"), ("hashlib.sha512", "SHA-512"),
    ("hashlib.sha3_256", "SHA3"), ("hashlib.sha3_512", "SHA3"),
    ("oqs.KeyEncapsulation", "ML-KEM"), ("oqs.Signature", "ML-DSA"),
    ("pqcrypto.kem", "ML-KEM"), ("pqcrypto.sign", "ML-DSA"),
    ("kyber_py", "ML-KEM"), ("dilithium_py", "ML-DSA"), ("mlkem", "ML-KEM"),
]
CALL_RULES.sort(key=lambda r: len(r[0]), reverse=True)

JWT_ALGS = {"RS": "RSA", "PS": "RSA", "ES": "ECDSA", "Ed": "EdDSA"}
HASHLIB_NEW = {"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "md4": "MD5"}
SIZE_KWARGS = ("key_size", "bits", "nbits")


def _match(dotted: str) -> str | None:
    for prefix, alg in CALL_RULES:
        if dotted == prefix or dotted.startswith(prefix + "."):
            return alg
    return None


def _jwt_alg(value: str) -> str | None:
    if len(value) == 5 and value[:2] in JWT_ALGS and value[2:].isdigit():
        return JWT_ALGS[value[:2]]
    if value in ("EdDSA",):
        return "EdDSA"
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel: str, lines: list[str]):
        self.rel, self.lines = rel, lines
        self.aliases: dict[str, str] = {}
        self.findings: list[Finding] = []
        self.imported: dict[str, tuple[int, str]] = {}  # alg -> (line, evidence) from imports
        self.called: set[str] = set()
        self.alias_line: dict[str, int] = {}
        self.used_lines: set[int] = set()

    def _line(self, n: int) -> str:
        return self.lines[n - 1] if 0 < n <= len(self.lines) else ""

    def _ignored(self, n: int) -> bool:
        return IGNORE_MARK in self._line(n)

    def _add(self, alg: str, node: ast.AST, size: int | None = None, confidence: str = "high", **extra):
        n = getattr(node, "lineno", 1)
        if self._ignored(n):
            return
        self.findings.append(Finding(alg, self.rel, n, "python-ast", self._line(n), size, confidence, extra))

    # --- imports -------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            local = a.asname or a.name.split(".")[0]
            self.aliases[local] = a.name if a.asname else a.name.split(".")[0]
            self.alias_line[local] = node.lineno
            alg = _match(a.name)
            if alg:
                self.imported.setdefault(alg, (node.lineno, self._line(node.lineno)))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for a in node.names:
            full = f"{mod}.{a.name}" if mod else a.name
            self.aliases[a.asname or a.name] = full
            self.alias_line[a.asname or a.name] = node.lineno
            alg = _match(full)
            if alg:
                self.imported.setdefault(alg, (node.lineno, self._line(node.lineno)))

    # --- names and calls -------------------------------------------------------------
    def _dotted(self, node: ast.AST) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        self._last_head = node.id
        head = self.aliases.get(node.id, node.id)
        return ".".join([head, *reversed(parts)])

    def _mark_used(self) -> None:
        line = self.alias_line.get(getattr(self, "_last_head", ""))
        if line:
            self.used_lines.add(line)

    @staticmethod
    def _int(node: ast.AST | None) -> int | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        return None

    def _key_size(self, call: ast.Call, alg: str, dotted: str) -> int | None:
        for kw in call.keywords:
            if kw.arg in SIZE_KWARGS:
                return self._int(kw.value)
        if alg != "RSA":
            return None
        if dotted.endswith("generate_private_key") and len(call.args) >= 2:
            return self._int(call.args[1])
        if call.args and (dotted.endswith(".generate") or dotted.endswith("newkeys")):
            return self._int(call.args[0])
        return None

    def visit_Call(self, node: ast.Call) -> None:
        dotted = self._dotted(node.func)
        if dotted:
            alg = _match(dotted)
            if alg:
                self.called.add(alg)
                self._mark_used()
                self._add(alg, node, self._key_size(node, alg, dotted), call=dotted)
            elif dotted == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant):
                name = str(node.args[0].value).lower()
                if name in HASHLIB_NEW:
                    self.called.add(HASHLIB_NEW[name])
                    self._add(HASHLIB_NEW[name], node, call=dotted)
            elif dotted.split(".")[0] == "jwt" or dotted.startswith("jose."):
                for kw in node.keywords:
                    vals = []
                    if kw.arg == "algorithm" and isinstance(kw.value, ast.Constant):
                        vals = [kw.value.value]
                    elif kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        vals = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
                    for v in vals:
                        alg = _jwt_alg(str(v))
                        if alg:
                            self.called.add(alg)
                            self._add(alg, node, call=dotted, jwt_alg=str(v))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        # Catch uses that are not calls, e.g. ``padding.OAEP(mgf=..., algorithm=hashes.SHA1())`` is a
        # call already, but ``ec.SECP256R1`` passed as a value is not.
        dotted = self._dotted(node)
        if dotted and dotted.startswith("cryptography.hazmat.primitives.asymmetric.ec.SECP"):
            self.called.add("ECDSA")
            self._mark_used()
            self._add("ECDSA", node, call=dotted, curve=dotted.rsplit(".", 1)[-1])
        self.generic_visit(node)

    def finish(self) -> list[Finding]:
        for alg, (line, text) in self.imported.items():
            if alg not in self.called and line not in self.used_lines and not self._ignored(line):
                self.findings.append(Finding(alg, self.rel, line, "python-ast", text, None, "medium",
                                             {"reason": "imported but no call found"}))
        # De-duplicate: one finding per (algorithm, line).
        seen, out = set(), []
        for f in sorted(self.findings, key=lambda f: (f.line, f.algorithm, -(f.key_size or 0))):
            if (f.algorithm, f.line) not in seen:
                seen.add((f.algorithm, f.line))
                out.append(f)
        return out


def scan_python(rel: str, text: str) -> list[Finding]:
    if not rel.endswith(".py"):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    v = _Visitor(rel, text.splitlines())
    v.visit(tree)
    return v.finish()
