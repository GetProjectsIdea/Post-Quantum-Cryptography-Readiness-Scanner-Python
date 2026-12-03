"""Run every detector over a folder and collect a de-duplicated inventory."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .detectors import ALL_DETECTORS
from .models import Finding
from .walker import DEFAULT_EXCLUDES, iter_files, read_text


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    started: str = ""
    version: str = __version__

    def by_status(self, status: str) -> list[Finding]:
        return [f for f in self.findings if f.status == status]

    def algorithms(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.algorithm] = counts.get(f.algorithm, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def scan_text(rel: str, text: str) -> list[Finding]:
    """Run all detectors on one file's text (handy for tests and editor integrations)."""
    found: list[Finding] = []
    for det in ALL_DETECTORS:
        found.extend(det(rel, text))
    seen, unique = set(), []
    for f in found:
        key = (f.algorithm, f.file, f.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def scan_path(root: str | Path, excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
              ignore_globs: tuple[str, ...] = (), min_confidence: str = "low") -> ScanResult:
    shown = str(root)
    root = Path(root).resolve()
    if not root.exists():
        raise FileNotFoundError(f"{root} does not exist")
    levels = {"low": 0, "medium": 1, "high": 2}
    floor = levels[min_confidence]
    res = ScanResult(root=shown, started=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    base = root if root.is_dir() else root.parent
    for path in iter_files(root, excludes, ignore_globs):
        text = read_text(path)
        if text is None:
            continue
        res.files_scanned += 1
        rel = path.relative_to(base).as_posix()
        res.findings.extend(f for f in scan_text(rel, text) if levels[f.confidence] >= floor)
    res.findings.sort(key=lambda f: (-f.severity_rank, f.file, f.line, f.algorithm))
    return res
