from pqc_scanner.detectors.config import scan_config


def algs(name, text):
    return sorted({f.algorithm for f in scan_config(name, text)})


def test_nginx_protocols_and_ciphers():
    text = ("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
            "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA:DES-CBC3-SHA:RC4-SHA;\n")
    assert algs("nginx.conf", text) == ["3DES", "DH", "ECDH", "RC4", "TLS1.0", "TLS1.1", "TLS1.2"]


def test_negated_ciphers_are_not_flagged():
    assert algs("nginx.conf", "ssl_ciphers HIGH:!RC4:!3DES:!aNULL;\n") == []


def test_tls13_only_and_hybrid_group_are_safe():
    found = scan_config("site.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n")
    assert {f.algorithm for f in found} == {"TLS1.3", "HYBRID-KEX"}
    assert all(f.status == "pq-safe" for f in found)


def test_classical_group_fallback_is_reported():
    assert "X25519" in algs("site.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;\n")


def test_yaml_min_version():
    assert algs("tls.yaml", "min_version: 1.2\n") == ["TLS1.2"]


def test_sshd_kex_hostkeys():
    text = ("HostKey /etc/ssh/ssh_host_rsa_key\n"
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256\n")
    assert algs("sshd_config", text) == ["DH", "HYBRID-KEX", "RSA", "X25519"]


def test_jwt_and_key_settings():
    assert algs("config.yaml", "jwt_algorithm: RS256\n") == ["RSA"]
    assert algs(".env", "JWT_ALG=ES384\n") == ["ECDSA"]
    assert algs("app.json", '{"alg": "EdDSA"}\n') == ["EdDSA"]
    assert algs("keys.toml", 'key_type = "EC"\n') == ["ECDSA"]
    f = scan_config("keys.yaml", "rsa_key_size: 1024\n")
    assert f[0].key_size == 1024 and f[0].severity == "critical"


def test_comments_and_non_config_files_skipped():
    assert scan_config("nginx.conf", "# ssl_protocols TLSv1;\n") == []
    assert scan_config("notes.md", "ssl_protocols TLSv1;\n") == []
    assert scan_config("a.conf", "ssl_protocols TLSv1; # pqc-scan: ignore\n") == []
