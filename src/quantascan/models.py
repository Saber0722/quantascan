"""Finding and report schema shared by every scanner, the classifier and the CBOM writer."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, computed_field

from quantascan import __version__
from quantascan.taxonomy import Severity, Threat, VulnClass, info

Source = Literal["semgrep", "config", "certificate", "dependency"]


Exposure = Literal["handler", "entrypoint", "public", "module", "unreachable", "unknown"]


class Assessment(BaseModel):
    """Phase 2 context classifier verdict for one finding."""

    label: Literal["TP", "FP-Context", "FP-Safe", "FP-Test"]
    confidence: float
    rationale: str
    stage: str
    model: str | None = None
    guidance: list[str] = Field(default_factory=list, description="NIST citations")

    @property
    def keep(self) -> bool:
        return self.label == "TP"


class Reachability(BaseModel):
    """CodeQL call-graph exposure of the function containing a finding."""

    exposure: Exposure
    function: str | None = None
    hops_from_entry: int | None = None
    hops_from_handler: int | None = None
    callers: int = 0


class Finding(BaseModel):
    vuln_class: VulnClass
    primitive: str = Field(description="Normalised algorithm name, e.g. RSA, ECDSA, X25519, MD5")
    file: str = Field(description="Path relative to scan root, forward slashes")
    line: int = Field(description="1-based line; 0 = whole file (e.g. DER certificate)")
    end_line: int | None = None
    source: Source
    rule_id: str
    language: str | None = None
    snippet: str = ""
    message: str = ""
    library: str | None = None
    key_size: int | None = None
    curve: str | None = None
    is_test_path: bool = False
    severity: Severity | None = None
    extra: dict[str, str] = Field(default_factory=dict)
    assessment: Assessment | None = None
    reachability: Reachability | None = None

    def model_post_init(self, _ctx: object) -> None:
        if self.severity is None:
            self.severity = self._default_severity()

    def _default_severity(self) -> Severity:
        sev = info(self.vuln_class).severity
        if self.primitive == "RSA" and self.key_size and self.key_size < 2048:
            return Severity.CRITICAL
        return sev

    @computed_field  # type: ignore[prop-decorator]
    @property
    def threat(self) -> Threat:
        return info(self.vuln_class).threat

    @computed_field  # type: ignore[prop-decorator]
    @property
    def replacement(self) -> str:
        return info(self.vuln_class).replacement

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        key = f"{self.file}:{self.line}:{self.vuln_class}:{self.primitive}:{self.rule_id}"
        return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:12]


class ScanReport(BaseModel):
    tool: str = "quantascan"
    version: str = __version__
    target: str
    scanned_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))
    files_scanned: int = 0
    errors: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def summary(self) -> dict[str, dict[str, int]]:
        return {
            "by_class": dict(Counter(f.vuln_class.value for f in self.findings).most_common()),
            "by_primitive": dict(Counter(f.primitive for f in self.findings).most_common()),
            "by_severity": dict(Counter(f.severity.value for f in self.findings).most_common()),
            "by_source": dict(Counter(f.source for f in self.findings).most_common()),
        }
