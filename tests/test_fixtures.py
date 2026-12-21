"""Rule-level regression tests driven by `expect:` comments in tests/fixtures.

Every fixture line carrying `expect: <class>[, <class>]` must produce exactly those classes,
and no other line in a fixture may produce a finding (that would be a false positive).
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

from quantascan.discovery.engine import scan
from quantascan.models import ScanReport

FIXTURES = Path(__file__).parent / "fixtures"
_EXPECT = re.compile(
    r"(?:#|//|<!--)\s*expect:\s*((?:[a-z0-9]+(?:-[a-z0-9]+)*)(?:\s*,\s*[a-z0-9]+(?:-[a-z0-9]+)*)*)"
)


def _expected() -> dict[str, Counter]:
    out: dict[str, Counter] = {}
    for p in sorted(FIXTURES.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(FIXTURES).as_posix()
        c: Counter = Counter()
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            if m := _EXPECT.search(line):
                for cls in m.group(1).split(","):
                    if cls.strip():
                        c[(i, cls.strip())] += 1
        out[rel] = c
    return out


EXPECTED = _expected()


@pytest.fixture(scope="module")
def report() -> ScanReport:
    return scan(FIXTURES)


def test_no_scanner_errors(report: ScanReport) -> None:
    assert report.errors == []


@pytest.mark.parametrize("relfile", sorted(EXPECTED))
def test_fixture_file(report: ScanReport, relfile: str) -> None:
    prefix = FIXTURES.name + "/"
    actual = Counter(
        (f.line, f.vuln_class.value)
        for f in report.findings
        if f.file.removeprefix(prefix) == relfile
    )
    expected = EXPECTED[relfile]
    missing = expected - actual
    unexpected = actual - expected
    assert not missing and not unexpected, (
        f"\n  missing (false negatives): {sorted(missing.elements())}"
        f"\n  unexpected (false positives): {sorted(unexpected.elements())}"
    )


def test_fixtures_cover_at_least_15_classes() -> None:
    classes = {cls for c in EXPECTED.values() for (_, cls) in c}
    assert len(classes) >= 15, sorted(classes)
