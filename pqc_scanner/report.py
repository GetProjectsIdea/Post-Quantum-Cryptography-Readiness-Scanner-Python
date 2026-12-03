"""Scoring and report writers: terminal summary, JSON, Markdown, CycloneDX CBOM and SARIF."""
from __future__ import annotations

import json
from collections import defaultdict

from .knowledge import ALGORITHMS, DEPRECATED, PQ_SAFE, VULNERABLE, WEAKENED
from .scanner import ScanResult

PENALTY = {"critical": 25, "high": 8, "medium": 4, "low": 1, "info": 0}
MAX_HITS_PER_ALGORITHM = 4
PRIORITY = {"PRIVATE-KEY-FILE": 0, "key-exchange": 1, "encryption/signature": 2, "signature": 3,
            "protocol": 4, "hash": 5, "symmetric": 6}


def readiness_score(result: ScanResult) -> dict:
    """0-100 score (100 = nothing quantum-vulnerable found). Repeated hits of one algorithm are capped
    so a big codebase is not punished for size alone."""
    per_alg: dict[str, list[int]] = defaultdict(list)
    for f in result.findings:
        per_alg[f.algorithm].append(PENALTY[f.severity] * (0.5 if f.confidence == "low" else 1))
    penalty = sum(sum(sorted(v, reverse=True)[:MAX_HITS_PER_ALGORITHM]) for v in per_alg.values())
    score = max(0, round(100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    counts = {s: len(result.by_status(s)) for s in (VULNERABLE, DEPRECATED, WEAKENED, PQ_SAFE)}
    return {"score": score, "grade": grade, "counts": counts,
            "pq_ready_signals": sorted({f.algorithm for f in result.by_status(PQ_SAFE)})}


def migration_plan(result: ScanResult) -> list[dict]:
    """Group non-safe findings into an ordered to-do list (private keys first, then key exchange
    because of harvest-now-decrypt-later, then signatures, then legacy hashes and ciphers)."""
    groups: dict[str, list] = defaultdict(list)
    for f in result.findings:
        if f.status != PQ_SAFE:
            groups[f.algorithm].append(f)
    plan = []
    for alg, items in groups.items():
        info = items[0].info
        plan.append({"algorithm": alg, "family": info.family, "status": info.status,
                     "severity": max(items, key=lambda f: f.severity_rank).severity,
                     "occurrences": len(items), "files": sorted({f.file for f in items}),
                     "replacement": info.replacement, "why": info.note})
    plan.sort(key=lambda p: (p["severity"] != "critical", PRIORITY.get(p["algorithm"], PRIORITY.get(p["family"], 9)),
                             -["info", "low", "medium", "high", "critical"].index(p["severity"]), p["algorithm"]))
    for i, p in enumerate(plan, 1):
        p["step"] = i
    return plan


def to_json(result: ScanResult) -> str:
    return json.dumps({
        "tool": "pqc-readiness-scanner", "version": result.version, "root": result.root,
        "scanned_at": result.started, "files_scanned": result.files_scanned,
        "readiness": readiness_score(result), "algorithms": result.algorithms(),
        "migration_plan": migration_plan(result),
        "findings": [f.to_dict() for f in result.findings]}, indent=2)


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "'")


def to_markdown(result: ScanResult, max_rows: int = 200) -> str:
    r = readiness_score(result)
    c = r["counts"]
    lines = [
        "# Post-Quantum Cryptography Readiness Report", "",
        f"- **Scanned:** `{result.root}` ({result.files_scanned} files) at {result.started}",
        f"- **Readiness score:** **{r['score']}/100 (grade {r['grade']})**",
        f"- **Quantum-vulnerable:** {c[VULNERABLE]} · **Deprecated today:** {c[DEPRECATED]} · "
        f"**Weakened:** {c[WEAKENED]} · **PQ-safe:** {c[PQ_SAFE]}",
        f"- **Post-quantum signals found:** {', '.join(r['pq_ready_signals']) or 'none yet'}", "",
        "## Migration plan (do these in order)", "",
        "| Step | Algorithm | Status | Severity | Uses | Replace with |", "|---|---|---|---|---|---|"]
    for p in migration_plan(result):
        lines.append(f"| {p['step']} | {p['algorithm']} | {p['status']} | {p['severity']} | {p['occurrences']} | "
                     f"{_md_escape(p['replacement'])} |")
    lines += ["", "## Cryptographic inventory (CBOM)", "",
              "| Severity | Algorithm | Size | File:line | Detector | Evidence |", "|---|---|---|---|---|---|"]
    for f in result.findings[:max_rows]:
        lines.append(f"| {f.severity} | {f.algorithm} | {f.key_size or ''} | `{_md_escape(f.file)}:{f.line}` | {f.detector} | "
                     f"`{_md_escape(f.evidence)}` |")
    if len(result.findings) > max_rows:
        lines.append(f"\n_{len(result.findings) - max_rows} more findings in the JSON report._")
    lines += ["", "> Defensive inventory only. Nothing was modified, and private key contents are never printed.", ""]
    return "\n".join(lines)


_PRIMITIVE = {"RSA": "pke", "ECDSA": "signature", "EdDSA": "signature", "DSA": "signature", "ECDH": "key-agree",
              "X25519": "key-agree", "DH": "key-agree", "ML-KEM": "kem", "ML-DSA": "signature",
              "SLH-DSA": "signature", "LMS/XMSS": "signature", "HYBRID-KEX": "kem", "MD5": "hash",
              "SHA-1": "hash", "SHA-224": "hash", "SHA-256": "hash", "SHA-384": "hash", "SHA-512": "hash",
              "SHA3": "hash", "AES-128": "block-cipher", "AES-256": "block-cipher", "3DES": "block-cipher",
              "DES": "block-cipher", "RC4": "stream-cipher", "ChaCha20": "stream-cipher", "HMAC-SHA256": "mac"}


def to_cyclonedx(result: ScanResult) -> str:
    """CycloneDX 1.6 CBOM: one cryptographic-asset component per algorithm with every occurrence."""
    comps = []
    for alg, items in sorted({f.algorithm: [x for x in result.findings if x.algorithm == f.algorithm]
                              for f in result.findings}.items()):
        info = items[0].info
        if alg in ("TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"):
            props = {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": alg[3:]}}
        elif alg == "PRIVATE-KEY-FILE":
            props = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}}
        else:
            props = {"assetType": "algorithm", "algorithmProperties": {
                "primitive": _PRIMITIVE.get(alg, "other"),
                "nistQuantumSecurityLevel": 0 if info.status in (VULNERABLE, DEPRECATED) else
                (1 if info.status == WEAKENED else 3)}}
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/{alg}", "name": alg,
                      "cryptoProperties": props,
                      "properties": [{"name": "pqc:status", "value": info.status},
                                     {"name": "pqc:replacement", "value": info.replacement}],
                      "evidence": {"occurrences": [{"location": f.file, "line": f.line} for f in items]}})
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                       "metadata": {"timestamp": result.started,
                                    "tools": {"components": [{"type": "application", "name": "pqc-readiness-scanner",
                                                              "version": result.version}]}},
                       "components": comps}, indent=2)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0 so findings show up in GitHub code scanning."""
    rules = {}
    res = []
    for f in result.findings:
        if f.status == PQ_SAFE:
            continue
        rid = f"PQC-{f.algorithm}"
        rules.setdefault(rid, {"id": rid, "name": f.algorithm,
                               "shortDescription": {"text": f"{f.algorithm} is {f.status}"},
                               "help": {"text": f"Replace with: {f.info.replacement}. {f.info.note}"}})
        res.append({"ruleId": rid, "level": _SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.algorithm} ({f.status}) found by {f.detector}"},
                    "partialFingerprints": {"pqcFinding/v1": f.fingerprint},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                        "region": {"startLine": f.line}}}]})
    return json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "pqc-readiness-scanner", "version": result.version,
                                                     "rules": list(rules.values())}}, "results": res}]}, indent=2)


def known_algorithms_table() -> str:
    rows = ["| Algorithm | Family | Status | Replace with |", "|---|---|---|---|"]
    for a in ALGORITHMS.values():
        rows.append(f"| {a.name} | {a.family} | {a.status} | {_md_escape(a.replacement)} |")
    return "\n".join(rows)
