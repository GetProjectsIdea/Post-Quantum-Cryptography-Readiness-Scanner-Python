"""Pattern detector for non-Python source code (Java, JavaScript/TypeScript, Go, C#, PHP, Rust, C).

Regexes are deliberately specific (API names, not bare words like "rsa") to keep false
positives low. Python files are handled by the AST detector instead.
"""
from __future__ import annotations

import re

from ..models import Finding

IGNORE_MARK = "pqc-scan: ignore"

SOURCE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs", ".c",
                   ".h", ".cc", ".cpp", ".hpp", ".cs", ".php", ".rb", ".swift", ".scala", ".sh"}

# (regex, algorithm, size-group-name or None)
RULES: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I if i else 0), a) for p, a, i in [
    # Java / Kotlin
    (r'KeyPairGenerator\.getInstance\(\s*"RSA"', "RSA", False),
    (r'KeyPairGenerator\.getInstance\(\s*"(?:EC|ECDSA)"', "ECDSA", False),
    (r'KeyPairGenerator\.getInstance\(\s*"(?:DH|DiffieHellman)"', "DH", False),
    (r'KeyPairGenerator\.getInstance\(\s*"DSA"', "DSA", False),
    (r'KeyAgreement\.getInstance\(\s*"ECDH"', "ECDH", False),
    (r'Cipher\.getInstance\(\s*"RSA', "RSA", False),
    (r'Cipher\.getInstance\(\s*"(?:DESede|TripleDES)', "3DES", False),
    (r'Cipher\.getInstance\(\s*"DES[/"]', "DES", False),
    (r'Cipher\.getInstance\(\s*"RC4"', "RC4", False),
    (r'Signature\.getInstance\(\s*"\w*with(?:RSA)', "RSA", False),
    (r'Signature\.getInstance\(\s*"\w*with(?:ECDSA)', "ECDSA", False),
    (r'MessageDigest\.getInstance\(\s*"MD5"', "MD5", False),
    (r'MessageDigest\.getInstance\(\s*"SHA-?1"', "SHA-1", False),
    # Node.js
    (r"generateKeyPair(?:Sync)?\(\s*['\"]rsa(?:-pss)?['\"]", "RSA", False),
    (r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]", "ECDSA", False),
    (r"generateKeyPair(?:Sync)?\(\s*['\"]ed(?:25519|448)['\"]", "EdDSA", False),
    (r"generateKeyPair(?:Sync)?\(\s*['\"]x(?:25519|448)['\"]", "X25519", False),
    (r"generateKeyPair(?:Sync)?\(\s*['\"](?:dh|dsa)['\"]", "DH", False),
    (r"createECDH\(", "ECDH", False),
    (r"createDiffieHellman\(", "DH", False),
    (r"publicEncrypt\(|privateDecrypt\(", "RSA", False),
    (r"createHash\(\s*['\"]md5['\"]", "MD5", True),
    (r"createHash\(\s*['\"]sha1['\"]", "SHA-1", True),
    (r"createCipheriv\(\s*['\"]des-ede3", "3DES", True),
    (r"createCipheriv\(\s*['\"]rc4", "RC4", True),
    (r"name:\s*['\"]RSA-(?:OAEP|PSS)['\"]|name:\s*['\"]RSASSA-PKCS1-v1_5['\"]", "RSA", False),
    (r"name:\s*['\"]ECDSA['\"]", "ECDSA", False),
    (r"name:\s*['\"]ECDH['\"]", "ECDH", False),
    (r"node-forge|forge\.pki\.rsa", "RSA", False),
    # Go
    (r"\brsa\.GenerateKey\(", "RSA", False),
    (r"\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|SignPKCS1v15|SignPSS)\(", "RSA", False),
    (r"\becdsa\.(?:GenerateKey|Sign|SignASN1)\(", "ECDSA", False),
    (r"\becdh\.(?:P256|P384|P521)\(\)", "ECDH", False),
    (r"\becdh\.X25519\(\)", "X25519", False),
    (r"\bed25519\.(?:GenerateKey|Sign)\(", "EdDSA", False),
    (r"\bmd5\.(?:New|Sum)\(", "MD5", False),
    (r"\bsha1\.(?:New|Sum)\(", "SHA-1", False),
    (r"\bdes\.NewTripleDESCipher\(", "3DES", False),
    (r"\bmlkem\.(?:GenerateKey768|GenerateKey1024|NewEncapsulationKey768)", "ML-KEM", False),
    (r"X25519MLKEM768", "HYBRID-KEX", False),
    # C# / .NET
    (r"\bRSA\.Create\(|new\s+RSACryptoServiceProvider\(", "RSA", False),
    (r"\bECDsa\.Create\(", "ECDSA", False),
    (r"\bECDiffieHellman\.Create\(", "ECDH", False),
    (r"\bMD5\.Create\(|new\s+MD5CryptoServiceProvider", "MD5", False),
    (r"\bSHA1\.Create\(|new\s+SHA1Managed", "SHA-1", False),
    (r"\bTripleDES\.Create\(", "3DES", False),
    # PHP
    (r"OPENSSL_KEYTYPE_RSA", "RSA", False),
    (r"OPENSSL_KEYTYPE_EC", "ECDSA", False),
    (r"\bmd5\(\s*\$", "MD5", False),
    (r"\bsha1\(\s*\$", "SHA-1", False),
    # C / OpenSSL
    (r"\bRSA_generate_key(?:_ex)?\(|EVP_PKEY_RSA\b", "RSA", False),
    (r"\bEC_KEY_new_by_curve_name\(|EVP_PKEY_EC\b", "ECDSA", False),
    (r"\bDH_generate_key\(", "DH", False),
    (r"\bEVP_md5\(\)", "MD5", False),
    (r"\bEVP_sha1\(\)", "SHA-1", False),
    # Rust
    (r"\bRsaPrivateKey::new\(", "RSA", False),
    (r"p256::ecdsa|k256::ecdsa", "ECDSA", False),
    (r"\bml_kem::|\bMlKem768\b", "ML-KEM", False),
    (r"\bml_dsa::|\bMlDsa65\b", "ML-DSA", False),
]]

SIZE_RE = re.compile(r"(?:modulusLength\s*:\s*|initialize\(\s*|GenerateKey\(\s*rand\.Reader\s*,\s*|"
                     r"RSA\.Create\(\s*|private_key_bits['\"]?\s*=>\s*)(\d{3,5})")


def scan_source(rel: str, text: str) -> list[Finding]:
    suffix = "." + rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    if suffix not in SOURCE_SUFFIXES:
        return []
    out: list[Finding] = []
    lines = text.splitlines()
    for n, line in enumerate(lines, 1):
        if IGNORE_MARK in line:
            continue
        seen = set()
        for rx, alg in RULES:
            if alg in seen or not rx.search(line):
                continue
            seen.add(alg)
            size = None
            if alg == "RSA":
                window = "\n".join(lines[max(0, n - 3): n + 3])
                m = SIZE_RE.search(window)
                size = int(m.group(1)) if m else None
            out.append(Finding(alg, rel, n, "source-pattern", line, size))
    return out
