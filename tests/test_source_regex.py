import pytest

from pqc_scanner.detectors.source_regex import scan_source


@pytest.mark.parametrize("file,line,expected", [
    ("A.java", 'KeyPairGenerator.getInstance("RSA");', "RSA"),
    ("A.java", 'KeyPairGenerator.getInstance("EC");', "ECDSA"),
    ("A.java", 'KeyAgreement.getInstance("ECDH");', "ECDH"),
    ("A.java", 'Cipher.getInstance("DESede/CBC/PKCS5Padding");', "3DES"),
    ("A.java", 'MessageDigest.getInstance("MD5");', "MD5"),
    ("A.kt", 'Signature.getInstance("SHA256withECDSA")', "ECDSA"),
    ("a.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 4096 })", "RSA"),
    ("a.ts", "crypto.generateKeyPair('ed25519', cb)", "EdDSA"),
    ("a.js", "const e = crypto.createECDH('secp256k1')", "ECDH"),
    ("a.mjs", "createHash('SHA1')", "SHA-1"),
    ("a.js", "subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])", "ECDSA"),
    ("main.go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)", "RSA"),
    ("main.go", "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "ECDSA"),
    ("main.go", "dk, _ := mlkem.GenerateKey768()", "ML-KEM"),
    ("main.go", "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}", "HYBRID-KEX"),
    ("A.cs", "using var rsa = RSA.Create(2048);", "RSA"),
    ("a.php", "openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);", "RSA"),
    ("a.c", "EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);", "RSA"),
    ("lib.rs", "let k = RsaPrivateKey::new(&mut rng, 2048)?;", "RSA"),
])
def test_language_patterns(file, line, expected):
    found = scan_source(file, line)
    assert expected in {f.algorithm for f in found}


def test_rsa_key_size_from_nearby_lines():
    code = "const k = crypto.generateKeyPairSync('rsa', {\n  modulusLength: 1024,\n});"
    f = scan_source("a.js", code)[0]
    assert f.key_size == 1024 and f.severity == "critical"


def test_python_files_are_left_to_ast_detector():
    assert scan_source("a.py", 'KeyPairGenerator.getInstance("RSA")') == []


def test_ignore_mark_and_plain_words():
    assert scan_source("a.js", "createHash('md5') // pqc-scan: ignore") == []
    assert scan_source("a.js", "// we talk about RSA and ECDSA in this comment") == []
