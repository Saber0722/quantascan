"""Reachability: pure call-graph logic, plus CodeQL end-to-end on the fixtures when available."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

from quantascan.config import settings
from quantascan.reachability.codeql import CallGraph, build_callgraph

FIX = Path(__file__).parent / "fixtures" / "reach"


def _graph() -> CallGraph:
    g = CallGraph(languages={"python"})
    g.add_function("a.py", 1, 5, "handler", "handler")
    g.add_function("a.py", 10, 15, "_helper", "")
    g.add_function("a.py", 20, 25, "_crypto", "")
    g.add_function("a.py", 30, 35, "api", "public")
    g.add_function("a.py", 40, 45, "_only_api", "")
    g.add_function("a.py", 50, 55, "_boot", "")
    g.add_function("a.py", 60, 65, "_dead", "")
    g.add_function("a.py", 61, 63, "_nested_dead", "")
    g.add_edge(("a.py", 1), ("a.py", 10))
    g.add_edge(("a.py", 10), ("a.py", 20))
    g.add_edge(("a.py", 30), ("a.py", 40))
    g.add_edge(("a.py", 0), ("a.py", 50))
    g.finalize()
    return g


@pytest.mark.parametrize(
    ("line", "exposure", "hops"),
    [
        (3, "handler", 0),
        (22, "handler", 2),
        (42, "public", None),
        (52, "module", None),
        (62, "unreachable", None),  # innermost function wins
        (100, "module", None),  # outside any function
    ],
)
def test_assess(line, exposure, hops):
    r = _graph().assess("a.py", line, "python")
    assert r.exposure == exposure
    assert r.hops_from_handler == hops


def test_unknown_language_and_whole_file():
    g = _graph()
    assert g.assess("a.py", 3, "go").exposure == "unknown"
    assert g.assess("a.py", 0, "python").exposure == "unknown"


def _expected(root: Path) -> dict[tuple[str, int], str]:
    out = {}
    for p in root.rglob("*"):
        if p.suffix in {".py", ".java", ".go"}:
            for i, ln in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                m = re.search(r"reach: (\w+)", ln)
                if m:
                    out[(p.relative_to(root).as_posix(), i)] = m.group(1)
    return out


@pytest.mark.skipif(shutil.which(settings.codeql_bin) is None, reason="CodeQL CLI not on PATH")
@pytest.mark.parametrize("lang", ["python", "java", "go"])
def test_codeql_fixtures(lang):
    if lang == "go" and shutil.which("go") is None:
        pytest.skip("Go toolchain not on PATH")
    root = FIX / lang
    graph, errors = build_callgraph(root, languages={lang})
    assert errors == []
    expected = _expected(root)
    assert expected
    got = {k: graph.assess(k[0], k[1], lang).exposure for k in expected}
    assert got == expected
