import json

from conftest import EXAMPLES

from pqc_scanner.models import Finding
from pqc_scanner.report import (
    known_algorithms_table,
    migration_plan,
    readiness_score,
    to_cyclonedx,
    to_json,
    to_markdown,
    to_sarif,
)
from pqc_scanner.scanner import ScanResult, scan_path


def result(*findings):
    return ScanResult(root="demo", findings=list(findings), files_scanned=1, started="2026-12-03T00:00:00+00:00")


def test_clean_project_scores_100():
    r = readiness_score(result())
    assert r["score"] == 100 and r["grade"] == "A"


def test_score_drops_and_is_capped_per_algorithm():
    many = [Finding("MD5", "a.py", i, "python-ast", "md5") for i in range(1, 50)]
    r = readiness_score(result(*many))
    assert r["score"] == 100 - 4 * 8
    assert readiness_score(result(Finding("RSA", "a.py", 1, "x", "", 1024)))["score"] == 75


def test_low_confidence_counts_half():
    r = readiness_score(result(Finding("RSA", "r.txt", 1, "dependency", "pyjwt", confidence="low")))
    assert r["score"] == 100 and readiness_score(result(Finding("RSA", "a", 1, "x", "")))["score"] == 92


def test_score_never_negative_and_grades():
    res = scan_path(EXAMPLES / "legacy-campus-portal")
    assert 0 <= readiness_score(res)["score"] < 40 and readiness_score(res)["grade"] == "F"
    assert readiness_score(scan_path(EXAMPLES / "pq-ready-service"))["grade"] == "A"


def test_plan_puts_critical_then_key_exchange_first():
    plan = migration_plan(result(
        Finding("MD5", "a", 1, "x", ""), Finding("ECDSA", "a", 2, "x", ""), Finding("ECDH", "a", 3, "x", ""),
        Finding("PRIVATE-KEY-FILE", "k.pem", 1, "private-key", "")))
    assert [p["algorithm"] for p in plan] == ["PRIVATE-KEY-FILE", "ECDH", "ECDSA", "MD5"]
    assert [p["step"] for p in plan] == [1, 2, 3, 4]


def test_plan_skips_pq_safe():
    assert migration_plan(result(Finding("ML-KEM", "a", 1, "x", ""))) == []


def test_json_report_round_trip():
    d = json.loads(to_json(scan_path(EXAMPLES / "legacy-campus-portal")))
    assert d["tool"] == "pqc-readiness-scanner" and d["findings"] and d["migration_plan"]
    f = d["findings"][0]
    assert {"algorithm", "file", "line", "status", "severity", "replacement", "id"} <= set(f)


def test_markdown_report():
    md = to_markdown(result(Finding("RSA", "a|b.py", 1, "x", "rsa | `x`", 2048)))
    assert "# Post-Quantum Cryptography Readiness Report" in md and "Migration plan" in md
    assert "a\\|b.py" in md and "| 2048 |" in md


def test_cyclonedx_cbom():
    d = json.loads(to_cyclonedx(scan_path(EXAMPLES / "legacy-campus-portal")))
    assert d["bomFormat"] == "CycloneDX" and d["specVersion"] == "1.6"
    names = {c["name"]: c for c in d["components"]}
    rsa = names["RSA"]
    assert rsa["type"] == "cryptographic-asset"
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert rsa["evidence"]["occurrences"]
    assert names["TLS1.0"]["cryptoProperties"]["assetType"] == "protocol"


def test_sarif_output():
    d = json.loads(to_sarif(result(Finding("RSA", "a.py", 3, "x", ""), Finding("ML-KEM", "b.py", 1, "x", ""))))
    run = d["runs"][0]
    assert d["version"] == "2.1.0" and len(run["results"]) == 1
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 3


def test_algorithms_table():
    t = known_algorithms_table()
    assert "| ML-KEM |" in t and "| RSA |" in t
