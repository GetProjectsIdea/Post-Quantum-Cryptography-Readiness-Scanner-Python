import json

from conftest import EXAMPLES

from pqc_scanner.cli import main

LEGACY = str(EXAMPLES / "legacy-campus-portal")
PQ = str(EXAMPLES / "pq-ready-service")


def test_scan_prints_summary(capsys):
    assert main(["scan", LEGACY, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Readiness score:" in out and "Migration plan" in out and "\x1b[" not in out


def test_color_flag(capsys):
    main(["scan", PQ, "--color", "-f", "markdown"])
    assert "\x1b[" in capsys.readouterr().out


def test_json_to_stdout(capsys):
    assert main(["scan", PQ, "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["readiness"]["grade"] == "A"


def test_write_report_files(tmp_path, capsys):
    for fmt in ("json", "markdown", "cyclonedx", "sarif"):
        out = tmp_path / f"r.{fmt}"
        assert main(["scan", LEGACY, "-f", fmt, "-o", str(out), "--no-color"]) == 0
        assert out.read_text()
    assert "Report written" in capsys.readouterr().out


def test_fail_on_and_min_score_exit_codes(capsys):
    assert main(["scan", LEGACY, "--fail-on", "high", "--no-color"]) == 2
    assert main(["scan", PQ, "--fail-on", "high", "--no-color"]) == 0
    assert main(["scan", PQ, "--min-score", "90", "--no-color"]) == 0
    assert main(["scan", LEGACY, "--min-score", "50", "--no-color"]) == 2


def test_algorithms_command(capsys):
    assert main(["algorithms"]) == 0
    assert "ML-DSA" in capsys.readouterr().out


def test_tls_requires_ownership_consent(capsys):
    assert main(["tls", "example.com"]) == 3
    assert "own" in capsys.readouterr().err


def test_tls_connection_error(capsys):
    assert main(["tls", "127.0.0.1:1", "--insecure"]) == 1
