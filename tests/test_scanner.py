import os

import pytest
from conftest import EXAMPLES

from pqc_scanner.scanner import scan_path
from pqc_scanner.walker import MAX_FILE_BYTES, is_candidate


def test_legacy_example_inventory():
    res = scan_path(EXAMPLES / "legacy-campus-portal")
    algs = res.algorithms()
    for a in ("RSA", "ECDSA", "ECDH", "DH", "MD5", "SHA-1", "3DES", "TLS1.0", "TLS1.1"):
        assert a in algs, a
    assert res.files_scanned >= 10
    assert res.findings[0].severity == "critical"  # sorted worst first
    assert any(f.key_size == 1024 for f in res.findings)


def test_pq_ready_example_has_pq_signals():
    res = scan_path(EXAMPLES / "pq-ready-service")
    algs = res.algorithms()
    assert {"ML-KEM", "ML-DSA", "HYBRID-KEX", "TLS1.3"} <= set(algs)
    assert not any(f.severity in ("high", "critical") for f in res.findings)


def test_excludes_vendor_dirs_and_binary_files(tmp_path):
    (tmp_path / "node_modules" / "lib").mkdir(parents=True)
    (tmp_path / "node_modules" / "lib" / "x.js").write_text("createHash('md5')")
    (tmp_path / "blob.py").write_bytes(b"\x00\x01import hashlib\nhashlib.md5()")
    (tmp_path / "ok.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    res = scan_path(tmp_path)
    assert [f.file for f in res.findings] == ["ok.py"]


def test_large_files_and_unknown_extensions_skipped(tmp_path):
    (tmp_path / "big.py").write_text("import hashlib\nhashlib.md5()\n" + "#" * (MAX_FILE_BYTES + 10))
    (tmp_path / "image.png").write_text("createHash('md5')")
    assert scan_path(tmp_path).findings == []


@pytest.mark.skipif(os.name == "nt", reason="symlinks need admin rights on Windows")
def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("import hashlib\nhashlib.md5()\n")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "link.py").symlink_to(outside / "secret.py")
    assert scan_path(proj).findings == []


def test_ignore_globs_and_min_confidence(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("import hashlib\nhashlib.md5()\n")
    (tmp_path / "requirements.txt").write_text("pyjwt==2.9\n")
    assert len(scan_path(tmp_path).findings) == 2
    assert len(scan_path(tmp_path, ignore_globs=("tests/*",)).findings) == 1
    assert scan_path(tmp_path, ignore_globs=("tests/*",), min_confidence="medium").findings == []


def test_single_file_and_missing_path(tmp_path):
    f = tmp_path / "one.py"
    f.write_text("import hashlib\nhashlib.sha1()\n")
    res = scan_path(f)
    assert res.files_scanned == 1 and res.findings[0].file == "one.py"
    with pytest.raises(FileNotFoundError):
        scan_path(tmp_path / "nope")


def test_is_candidate_names(tmp_path):
    assert is_candidate(tmp_path / "sshd_config")
    assert is_candidate(tmp_path / ".env.production")
    assert is_candidate(tmp_path / "requirements-prod.txt")
    assert not is_candidate(tmp_path / "photo.jpg")


def test_scanner_never_modifies_files(tmp_path):
    p = tmp_path / "a.py"
    p.write_text("import hashlib\nhashlib.md5()\n")
    before = (p.read_bytes(), p.stat().st_mtime_ns)
    scan_path(tmp_path)
    assert (p.read_bytes(), p.stat().st_mtime_ns) == before
