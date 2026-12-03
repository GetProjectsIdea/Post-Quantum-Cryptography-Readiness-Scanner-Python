"""Data model for scan findings."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

from .knowledge import SEVERITY_ORDER, lookup

MAX_EVIDENCE = 120


def clean_evidence(text: str) -> str:
    """Shorten a matched line for the report and make sure no key material leaks."""
    text = " ".join(text.strip().split())
    if "PRIVATE KEY" in text and "-----" in text:
        return "[private key header - contents redacted]"
    if len(text) > MAX_EVIDENCE:
        text = text[: MAX_EVIDENCE - 3] + "..."
    return text


@dataclass
class Finding:
    algorithm: str
    file: str
    line: int
    detector: str
    evidence: str
    key_size: int | None = None
    confidence: str = "high"  # high | medium | low
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.evidence = clean_evidence(self.evidence)

    @property
    def info(self):
        return lookup(self.algorithm)

    @property
    def status(self) -> str:
        return self.info.status

    @property
    def severity(self) -> str:
        sev = self.info.severity
        # Small RSA keys are a problem today, not only after a quantum computer arrives.
        if self.algorithm == "RSA" and self.key_size and self.key_size < 2048:
            sev = "critical"
        # A low-confidence hint (for example a generic JWT library in requirements) is only a lead.
        if self.confidence == "low" and SEVERITY_ORDER[sev] > SEVERITY_ORDER["low"]:
            sev = "low"
        return sev

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER[self.severity]

    @property
    def fingerprint(self) -> str:
        raw = f"{self.algorithm}|{self.file}|{self.line}|{self.detector}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(status=self.status, severity=self.severity, family=self.info.family,
                 replacement=self.info.replacement, note=self.info.note, id=self.fingerprint)
        if not d["extra"]:
            d.pop("extra")
        return d
