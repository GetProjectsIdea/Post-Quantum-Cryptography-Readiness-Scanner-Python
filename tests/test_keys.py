import json
from pathlib import Path

from conftest import make_cert, pem_cert, pem_private
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from pqc_scanner.detectors.keys import scan_key_material
from pqc_scanner.scanner import scan_text


def test_rsa_certificate_reports_size_and_expiry(rsa_key):
    _, cert = make_cert(rsa_key, cn="campus.local")
    f = scan_key_material("certs/a.crt", pem_cert(cert))
    assert f[0].algorithm == "RSA" and f[0].key_size == 2048
    assert f[0].extra["subject"] == "CN=campus.local" and f[0].extra["expired"] is False


def test_ec_and_ed25519_certificates(ec_key, ed_key):
    assert scan_key_material("a.pem", pem_cert(make_cert(ec_key)[1]))[0].algorithm == "ECDSA"
    assert scan_key_material("b.pem", pem_cert(make_cert(ed_key)[1]))[0].algorithm == "EdDSA"


def test_sha1_signed_certificate_flags_hash():
    # Fixture made with: openssl req -x509 -sha1 (public certificate only, no key in the repo)
    text = (Path(__file__).parent / "fixtures" / "legacy-sha1.crt").read_text()
    found = {f.algorithm: f for f in scan_key_material("old.crt", text)}
    assert {"RSA", "SHA-1"} <= set(found) and found["RSA"].key_size == 2048


def test_public_key_pem(ec_key):
    pem = ec_key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    f = scan_key_material("pub.pem", pem)[0]
    assert f.algorithm == "ECDSA" and f.key_size == 256


def test_private_key_is_flagged_but_never_printed(rsa_key):
    pem = pem_private(rsa_key)
    found = scan_text("deploy/server.key", "# demo\n" + pem)
    algs = {f.algorithm for f in found}
    assert {"PRIVATE-KEY-FILE", "RSA"} <= algs
    pk = next(f for f in found if f.algorithm == "PRIVATE-KEY-FILE")
    assert pk.severity == "critical" and pk.line == 2 and pk.extra["key_algorithm"] == "RSA"
    body = "".join(pem.splitlines()[1:-1])
    dumped = json.dumps([f.to_dict() for f in found])
    assert body[:40] not in dumped and body[-40:] not in dumped


def test_encrypted_private_key_algorithm_unknown(ec_key):
    found = scan_key_material("k.pem", pem_private(ec_key, b"pass-phrase"))
    assert [f.algorithm for f in found] == ["PRIVATE-KEY-FILE"]
    assert "unknown" in found[0].extra["key_algorithm"]


def test_traditional_rsa_header():
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                          serialization.NoEncryption()).decode()
    assert "-----BEGIN RSA PRIVATE KEY-----" in pem
    assert {f.algorithm for f in scan_key_material("id_rsa", pem)} == {"PRIVATE-KEY-FILE", "RSA"}


def test_openssh_public_keys(rsa_key, ed_key):
    rsa_pub = rsa_key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    ed_pub = ed_key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    found = scan_key_material("authorized_keys", f"{rsa_pub} a@b\n{ed_pub} c@d\n")
    assert [(f.algorithm, f.key_size, f.line) for f in found] == [("RSA", 2048, 1), ("EdDSA", None, 2)]


def test_text_without_keys():
    assert scan_key_material("a.txt", "nothing to see here -----BEGIN nothing") == []
