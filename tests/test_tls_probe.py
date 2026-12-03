import json
import socket
import ssl
import threading

import pytest
from conftest import make_cert, pem_cert, pem_private
from cryptography.hazmat.primitives import hashes

from pqc_scanner.cli import main
from pqc_scanner.tls_probe import ConsentRequired, findings_from_probe, parse_target, probe


@pytest.fixture
def tls_server(tmp_path, ec_key):
    _, cert = make_cert(ec_key, hash_alg=hashes.SHA384(), cn="localhost")
    (tmp_path / "c.pem").write_text(pem_cert(cert))
    (tmp_path / "k.pem").write_text(pem_private(ec_key))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1], str(tmp_path / "c.pem")
    stop.set()
    t.join(2)
    srv.close()


def test_parse_target():
    assert parse_target("example.com") == ("example.com", 443)
    assert parse_target("https://example.com:8443/path") == ("example.com", 8443)
    assert parse_target("[::1]:9443") == ("::1", 9443)


def test_remote_hosts_need_consent():
    with pytest.raises(ConsentRequired):
        probe("example.com")


def test_probe_local_server(tls_server):
    port, _ = tls_server
    info = probe(f"127.0.0.1:{port}", verify=False)
    assert info["protocol"] == "TLSv1.3"
    assert info["cert_key_algorithm"] == "ECDSA" and info["cert_key_size"] == 256
    assert info["cert_signature_hash"] == "sha384"
    algs = {f.algorithm for f in findings_from_probe(info)}
    assert {"TLS1.3", "ECDSA"} <= algs


def test_probe_with_ca_verification(tls_server):
    port, ca = tls_server
    assert probe(f"localhost:{port}", cafile=ca)["cert_subject"] == "CN=localhost"


def test_findings_from_handshake_dict():
    info = {"target": "h:443", "protocol": "TLSv1.2", "group": "X25519MLKEM768", "cert_key_algorithm": "RSA",
            "cert_key_size": 2048, "cert_signature_hash": "sha1"}
    f = {x.algorithm: x for x in findings_from_probe(info)}
    assert set(f) == {"TLS1.2", "HYBRID-KEX", "RSA", "SHA-1"}
    assert f["RSA"].key_size == 2048 and f["RSA"].file == "tls://h:443"


def test_cli_tls_json(tls_server, capsys):
    port, _ = tls_server
    assert main(["tls", f"127.0.0.1:{port}", "--insecure"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["handshake"]["protocol"] == "TLSv1.3" and d["findings"]
