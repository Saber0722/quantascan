"""Call-graph reachability of findings with CodeQL (Python, Java, Go).

For every language present in the target we build a CodeQL database and run two small queries
(queries/codeql/<lang>/): `functions.ql` lists every function with its line span and entry-point
kind, `calls.ql` lists resolved call edges. A breadth-first search from the entry points then
gives each finding's exposure:

  handler      reachable from a request/message handler (route decorator, @GetMapping,
               servlet doGet, Go func taking http.ResponseWriter, ...)
  entrypoint   reachable from main()/init()
  public       reachable from the public API (library surface)
  module       runs at import/class-load time, or reachable only from such code
  unreachable  no path from any entry point (dead or test-only code)
  unknown      language not analysed, or the finding is not in source code

The result feeds Phase 3's exposure factor. Java uses build-mode none (no compilation needed);
Go needs the Go toolchain on PATH.
"""

from __future__ import annotations

import csv
import io
import shutil
import subprocess
import tempfile
from collections import defaultdict, deque
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from quantascan.config import PROJECT_ROOT, codeql_env, settings
from quantascan.discovery.fs import CODE_EXT, iter_files
from quantascan.models import Finding, Reachability

QUERIES = PROJECT_ROOT / "queries" / "codeql"
BUILD_MODE = {"python": "none", "java": "none", "go": "autobuild"}
RANK = ["handler", "entrypoint", "public", "module", "unreachable"]


class CodeQLError(RuntimeError):
    pass


Node = tuple[str, int]  # (relative file, start line); line 0 = module/class-load scope


@dataclass
class CallGraph:
    functions: dict[str, list[tuple[int, int, str, str]]] = field(
        default_factory=lambda: defaultdict(list)
    )  # file -> [(start, end, name, entry kind)]
    edges: dict[Node, set[Node]] = field(default_factory=lambda: defaultdict(set))
    callers: dict[Node, int] = field(default_factory=lambda: defaultdict(int))
    languages: set[str] = field(default_factory=set)

    def add_function(self, file: str, start: int, end: int, name: str, kind: str) -> None:
        self.functions[file].append((start, max(start, end), name, kind))

    def add_edge(self, caller: Node, callee: Node) -> None:
        if callee not in self.edges[caller]:
            self.edges[caller].add(callee)
            self.callers[callee] += 1

    def _distances(self, roots: Iterable[Node]) -> dict[Node, int]:
        dist: dict[Node, int] = {}
        queue: deque[Node] = deque()
        for r in roots:
            if r not in dist:
                dist[r] = 0
                queue.append(r)
        while queue:
            n = queue.popleft()
            for m in self.edges.get(n, ()):
                if m not in dist:
                    dist[m] = dist[n] + 1
                    queue.append(m)
        return dist

    def finalize(self) -> None:
        roots: dict[str, list[Node]] = defaultdict(list)
        for file, fns in self.functions.items():
            for start, _end, _name, kind in fns:
                if kind:
                    roots[kind].append((file, start))
        module_roots = [n for n in self.edges if n[1] == 0]
        self.dist = {
            "handler": self._distances(roots["handler"]),
            "entrypoint": self._distances(roots["main"] + roots["handler"]),
            "public": self._distances(roots["public"]),
            "module": self._distances(module_roots),
        }

    def enclosing(self, file: str, line: int) -> tuple[int, int, str, str] | None:
        best = None
        for fn in self.functions.get(file, ()):
            if fn[0] <= line <= fn[1] and (best is None or fn[0] >= best[0]):
                best = fn
        return best

    def assess(self, file: str, line: int, language: str | None) -> Reachability:
        if language not in self.languages or line <= 0:
            return Reachability(exposure="unknown")
        fn = self.enclosing(file, line)
        if fn is None:
            return Reachability(exposure="module")
        node = (file, fn[0])
        exposure = next((k for k in RANK[:-1] if node in self.dist[k]), "unreachable")
        entry = self.dist["entrypoint"].get(node)
        if entry is None:
            entry = self.dist["public"].get(node)
        return Reachability(
            exposure=exposure,
            function=fn[2],
            hops_from_entry=entry,
            hops_from_handler=self.dist["handler"].get(node),
            callers=self.callers.get(node, 0),
        )


def _codeql(*args: str, cwd: Path | None = None, timeout: int = 1800) -> str:
    exe = shutil.which(settings.codeql_bin)
    if exe is None:
        raise CodeQLError(f"CodeQL CLI not found ({settings.codeql_bin}); set QS_CODEQL_BIN")
    proc = subprocess.run(
        [exe, *args],
        cwd=cwd,
        env=codeql_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-5:]
        raise CodeQLError(
            f"codeql {args[0]} {args[1] if len(args) > 1 else ''}: " + " | ".join(tail)
        )
    return proc.stdout


def languages_in(target: Path) -> set[str]:
    return {CODE_EXT[p.suffix.lower()] for p in iter_files(target) if p.suffix.lower() in CODE_EXT}


def _table(db: Path, query: Path, work: Path) -> list[dict[str, str]]:
    bqrs = work / f"{query.parent.name}-{query.stem}.bqrs"
    _codeql("query", "run", "--database", str(db), "--output", str(bqrs), str(query))
    out = _codeql("bqrs", "decode", "--format=csv", str(bqrs))
    return list(csv.DictReader(io.StringIO(out)))


def build_callgraph(
    target: Path, *, languages: set[str] | None = None, work_dir: Path | None = None
) -> tuple[CallGraph, list[str]]:
    """Analyse `target`; returns the merged call graph and per-language error messages."""
    target = target.resolve()
    langs = languages_in(target) if languages is None else languages
    graph, errors = CallGraph(), []
    tmp = None
    if work_dir is None:
        tmp = tempfile.TemporaryDirectory(prefix="qs-codeql-")
        work_dir = Path(tmp.name)

    def analyse(lang: str) -> tuple[str, list[dict], list[dict]]:
        db = work_dir / f"db-{lang}"
        _codeql(
            "database", "create", str(db), f"--language={lang}",
            f"--source-root={target}", f"--build-mode={BUILD_MODE[lang]}",
            "--overwrite", "--quiet", "--threads=2",
        )  # fmt: skip
        return (
            lang,
            _table(db, QUERIES / lang / "functions.ql", work_dir),
            _table(db, QUERIES / lang / "calls.ql", work_dir),
        )

    try:
        # One CodeQL process per language, in parallel (each is mostly single-threaded I/O+JVM).
        with ThreadPoolExecutor(max_workers=max(1, min(3, len(langs)))) as pool:
            futures = {pool.submit(analyse, lang): lang for lang in sorted(langs)}
            for fut in as_completed(futures):
                lang = futures[fut]
                try:
                    _, functions, calls = fut.result()
                except (CodeQLError, subprocess.TimeoutExpired) as exc:
                    errors.append(f"reachability[{lang}]: {exc}")
                    continue
                for row in functions:
                    graph.add_function(
                        row["file"], int(row["start"]), int(row["end"]), row["name"], row["entry"]
                    )
                for row in calls:
                    graph.add_edge(
                        (row["cfile"], int(row["cline"])), (row["tfile"], int(row["tline"]))
                    )
                graph.languages.add(lang)
    finally:
        if tmp is not None:
            tmp.cleanup()
    graph.finalize()
    return graph, errors


_LANG_ALIAS = {"py": "python", "python": "python", "java": "java", "go": "go", "golang": "go"}


def annotate(findings: list[Finding], graph: CallGraph) -> None:
    for f in findings:
        if f.source == "semgrep":
            lang = _LANG_ALIAS.get((f.language or "").lower())
            f.reachability = graph.assess(f.file, f.line, lang)
