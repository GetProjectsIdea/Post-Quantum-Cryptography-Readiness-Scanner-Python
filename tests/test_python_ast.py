import pytest

from pqc_scanner.detectors.python_ast import scan_python


def algs(code):
    return sorted({f.algorithm for f in scan_python("app.py", code)})


@pytest.mark.parametrize("code,expected", [
    ("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)", ["RSA"]),
    ("from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP256R1())", ["ECDSA"]),
    ("from cryptography.hazmat.primitives.asymmetric import ec\nk.exchange(ec.ECDH(), peer)", ["ECDH"]),
    ("from cryptography.hazmat.primitives.asymmetric import dh\ndh.generate_parameters(generator=2, key_size=2048)", ["DH"]),
    ("from cryptography.hazmat.primitives.asymmetric import dsa\ndsa.generate_private_key(key_size=2048)", ["DSA"]),
    ("from cryptography.hazmat.primitives.asymmetric import ed25519\ned25519.Ed25519PrivateKey.generate()", ["EdDSA"]),
    ("from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X25519PrivateKey.generate()", ["X25519"]),
    ("from Crypto.PublicKey import RSA\nRSA.generate(2048)", ["RSA"]),
    ("from Cryptodome.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC)", ["3DES"]),
    ("from Crypto.Cipher import ARC4\nARC4.new(k)", ["RC4"]),
    ("import rsa\nrsa.newkeys(512)", ["RSA"]),
    ("import ecdsa\necdsa.SigningKey.generate()", ["ECDSA"]),
    ("import paramiko\nparamiko.RSAKey.generate(2048)", ["RSA"]),
    ("import hashlib\nhashlib.md5(b'x')", ["MD5"]),
    ("import hashlib\nhashlib.sha1(b'x')", ["SHA-1"]),
    ("import hashlib\nhashlib.new('md5')", ["MD5"]),
    ("import hashlib\nhashlib.sha384(b'x')", ["SHA-384"]),
    ("import oqs\noqs.KeyEncapsulation('ML-KEM-768')", ["ML-KEM"]),
    ("import oqs\noqs.Signature('ML-DSA-65')", ["ML-DSA"]),
    ("import jwt\njwt.encode(p, k, algorithm='ES256')", ["ECDSA"]),
    ("import jwt\njwt.decode(t, k, algorithms=['RS256', 'HS256'])", ["RSA"]),
    ("import jwt\njwt.encode(p, k, algorithm='HS256')", []),
])
def test_detects_algorithm(code, expected):
    assert algs(code) == expected


def test_resolves_import_aliases():
    code = "from cryptography.hazmat.primitives.asymmetric import rsa as r\nr.generate_private_key(65537, 3072)"
    f = scan_python("a.py", code)
    assert f[0].algorithm == "RSA" and f[0].key_size == 3072 and f[0].line == 2


def test_key_size_from_positional_and_keyword():
    assert scan_python("a.py", "import rsa\nrsa.newkeys(1024)")[0].key_size == 1024
    code = "from Crypto.PublicKey import RSA\nRSA.generate(bits=4096)"
    assert scan_python("a.py", code)[0].key_size == 4096


def test_small_rsa_key_is_critical():
    f = scan_python("a.py", "import rsa\nrsa.newkeys(1024)")[0]
    assert f.severity == "critical"


def test_import_without_call_is_medium_confidence():
    f = scan_python("a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n")
    assert len(f) == 1 and f[0].confidence == "medium" and f[0].line == 1


def test_ignore_comment_suppresses():
    code = "import hashlib\nhashlib.md5(b'cache-key')  # pqc-scan: ignore\n"
    assert scan_python("a.py", code) == []


def test_non_python_and_syntax_errors_are_skipped():
    assert scan_python("a.js", "import hashlib\nhashlib.md5()") == []
    assert scan_python("a.py", "def broken(:\n") == []


def test_one_finding_per_algorithm_per_line():
    code = "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP384R1())"
    assert len(scan_python("a.py", code)) == 1


def test_unrelated_names_are_not_flagged():
    code = "import json\nrsa_count = 3\njson.dumps({'algorithm': 'RS256'})\n"
    assert scan_python("a.py", code) == []
