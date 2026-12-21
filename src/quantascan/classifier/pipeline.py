"""Apply the Phase 2 stages to a discovery report: context classification + NIST guidance."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from quantascan.classifier.context import extract
from quantascan.classifier.knowledge import NistRetriever
from quantascan.classifier.lexical import role_of
from quantascan.classifier.llm import ClassifierConfig, ContextClassifier
from quantascan.discovery.fs import read_text
from quantascan.models import Assessment, ScanReport
from quantascan.taxonomy import info


def classify_report(
    report: ScanReport,
    config: ClassifierConfig | None = None,
    *,
    progress: Callable[[int, int], None] | None = None,
) -> None:
    """Attach an Assessment to every code finding (in place)."""
    root = Path(report.target)
    base = root.parent if root.is_file() else root
    clf = ContextClassifier(config or ClassifierConfig())
    code = [f for f in report.findings if f.source == "semgrep" and f.line > 0]
    for i, f in enumerate(code, 1):
        ctx = extract(base, f.file, f.line, radius=clf.cfg.radius)
        if ctx is None:
            continue
        text = read_text(base / f.file) or ""
        v = clf.classify(ctx, f.primitive, role_of(text, ctx.language, f.line))
        f.assessment = Assessment(
            label=v.label,  # type: ignore[arg-type]
            confidence=v.confidence,
            rationale=v.rationale,
            stage=v.stage,
            model=v.model,
        )
        if progress:
            progress(i, len(code))


def attach_guidance(report: ScanReport, k: int = 2) -> list[str]:
    """Cite the NIST passages behind each finding's replacement (one query per class)."""
    try:
        nist = NistRetriever()
    except Exception as exc:  # noqa: BLE001 - index missing or Ollama down
        return [f"guidance: {exc}"]
    cache: dict[str, list[str]] = {}
    for f in report.findings:
        key = f.vuln_class.value
        if key not in cache:
            ci = info(f.vuln_class)
            query = (
                f"{ci.title} quantum-vulnerable transition deprecated disallowed {ci.replacement}"
            )
            cache[key] = [p.cite() for p in nist.search(query, k=k)]
        if f.assessment is None:
            f.assessment = Assessment(
                label="TP", confidence=1.0, rationale="non-code finding", stage="discovery"
            )
        f.assessment.guidance = cache[key]
    return []
