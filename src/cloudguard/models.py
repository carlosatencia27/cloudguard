from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

from .checks import CHECKS

SEVERITIES = ("critical", "high", "medium", "low")


def rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


@dataclass(frozen=True)
class Finding:
    check_id: str
    source: str  # terraform | aws
    resource: str  # dirección de Terraform (aws_s3_bucket.reportes) o ARN/ID en AWS
    evidence: str
    file: str | None = None
    line: int | None = None
    region: str | None = None

    @property
    def check(self):
        return CHECKS[self.check_id]

    @property
    def severity(self) -> str:
        return self.check.severity

    @property
    def fingerprint(self) -> str:
        raw = f"{self.check_id}|{self.source}|{self.resource}|{self.region or ''}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        c = self.check
        return asdict(self) | {"severity": c.severity, "title": c.title, "why": c.why, "fix": c.fix,
                               "reference": c.reference, "service": c.service, "fingerprint": self.fingerprint}
