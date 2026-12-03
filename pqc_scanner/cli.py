"""Command line interface: ``pqc-scan scan PATH``, ``pqc-scan tls HOST``, ``pqc-scan algorithms``."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .knowledge import PQ_SAFE, SEVERITY_ORDER
from .report import (
    known_algorithms_table,
    migration_plan,
    readiness_score,
    to_cyclonedx,
    to_json,
    to_markdown,
    to_sarif,
)
from .scanner import ScanResult, scan_path
from .tls_probe import ConsentRequired, findings_from_probe, probe

WRITERS = {"json": to_json, "markdown": to_markdown, "md": to_markdown, "cyclonedx": to_cyclonedx,
           "sarif": to_sarif}
SHORT = {"RSA": "ML-KEM-768 for encryption, ML-DSA-65 for signatures", "DH": "ML-KEM-768 or hybrid X25519MLKEM768",
         "ECDH": "ML-KEM-768 or hybrid X25519MLKEM768", "ECDSA": "ML-DSA-65 (FIPS 204)",
         "EdDSA": "ML-DSA-65 (FIPS 204)", "DSA": "ML-DSA-65 (FIPS 204)",
         "PRIVATE-KEY-FILE": "remove from repo, rotate, use a secrets manager"}
COLORS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "32"}


def _c(code: str, text: str, enabled: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if enabled else text


def print_summary(result: ScanResult, color: bool, limit: int = 15, out=None) -> None:
    out = out or sys.stdout
    r = readiness_score(result)
    gcol = {"A": "1;32", "B": "1;32", "C": "1;33", "D": "1;31", "F": "1;31"}[r["grade"]]
    c = r["counts"]
    print(_c("1;36", "PQC Readiness Scanner", color) + f"  v{result.version}  (read-only, defensive)", file=out)
    print(f"Scanned {result.files_scanned} files in {result.root}", file=out)
    grade = f"{r['score']}/100 grade {r['grade']}"
    print(f"Readiness score: {_c(gcol, grade, color)}", file=out)
    print(f"Quantum-vulnerable {c['vulnerable']} | deprecated {c['deprecated']} | weakened {c['weakened']} | "
          f"pq-safe {c[PQ_SAFE]}", file=out)
    if r["pq_ready_signals"]:
        print("Post-quantum signals: " + _c("32", ", ".join(r["pq_ready_signals"]), color), file=out)
    shown = [f for f in result.findings if f.status != PQ_SAFE][:limit]
    if shown:
        print("\nTop findings:", file=out)
        for f in shown:
            size = f" {f.key_size}-bit" if f.key_size else ""
            print(f"  {_c(COLORS[f.severity], f'{f.severity.upper():8}', color)} {f.algorithm + size:16} "
                  f"{f.file}:{f.line}  [{f.detector}]", file=out)
        more = len([f for f in result.findings if f.status != PQ_SAFE]) - len(shown)
        if more > 0:
            print(f"  ... and {more} more (see the report file)", file=out)
    plan = migration_plan(result)
    if plan:
        print("\nMigration plan:", file=out)
        for p in plan[:8]:
            print(f"  {p['step']}. {_c('1', p['algorithm'], color)} x{p['occurrences']} -> {SHORT.get(p['algorithm'], p['replacement'])}", file=out)


def cmd_scan(args) -> int:
    result = scan_path(args.path, ignore_globs=tuple(args.ignore or ()), min_confidence=args.min_confidence)
    color = args.color or (not args.no_color and not os.environ.get("NO_COLOR") and sys.stdout.isatty())
    if args.output:
        Path(args.output).write_text(WRITERS[args.format](result), encoding="utf-8")
        print_summary(result, color)
        print(f"\nReport written to {args.output} ({args.format})")
    elif args.format in ("json", "cyclonedx", "sarif"):
        print(WRITERS[args.format](result))
    else:
        print_summary(result, color)
        if args.format in ("markdown", "md"):
            print("\n" + to_markdown(result))
    if args.fail_on:
        worst = max((f.severity_rank for f in result.findings), default=-1)
        if worst >= SEVERITY_ORDER[args.fail_on]:
            return 2
    if args.min_score is not None and readiness_score(result)["score"] < args.min_score:
        return 2
    return 0


def cmd_tls(args) -> int:
    try:
        info = probe(args.target, owned=args.i_own_this_host, verify=not args.insecure, cafile=args.cafile)
    except ConsentRequired as e:
        print(f"Refusing: {e}", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"Could not connect: {e}", file=sys.stderr)
        return 1
    found = [f.to_dict() for f in findings_from_probe(info)]
    print(json.dumps({"handshake": info, "findings": found}, indent=2))
    return 0


def cmd_algorithms(_args) -> int:
    print(known_algorithms_table())
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="pqc-scan", description="Inventory quantum-vulnerable cryptography in your own "
                                 "code, configs and certificates (read-only).")
    ap.add_argument("--version", action="version", version=f"pqc-scan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a folder or file")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-f", "--format", choices=sorted(WRITERS), default="markdown")
    s.add_argument("-o", "--output", help="write the report to this file")
    s.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="exit 2 if any finding is this severe (for CI)")
    s.add_argument("--min-score", type=int, help="exit 2 if the readiness score is below this value")
    s.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low")
    s.add_argument("--ignore", action="append", help="glob of relative paths to skip (repeatable)")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--color", action="store_true", help="force ANSI colours")
    s.set_defaults(func=cmd_scan)
    t = sub.add_parser("tls", help="inspect the TLS handshake of a server you own")
    t.add_argument("target", help="host[:port], default port 443")
    t.add_argument("--i-own-this-host", action="store_true", help="confirm you own or administer the server")
    t.add_argument("--insecure", action="store_true", help="skip certificate verification (self-signed dev servers)")
    t.add_argument("--cafile", help="extra CA bundle")
    t.set_defaults(func=cmd_tls)
    a = sub.add_parser("algorithms", help="print the built-in algorithm knowledge base")
    a.set_defaults(func=cmd_algorithms)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
