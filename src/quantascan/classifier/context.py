"""Code context for one candidate finding: a numbered window plus the enclosing definition.

Only what a scanner can see is used: the file's own text, its path and the flagged line. Nothing
from any benchmark's labels or the baseline's LLM commentary reaches the classifier.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from quantascan.discovery.fs import is_test_path, read_text

LANG_BY_EXT = {
    ".py": "python",
    ".java": "java",
    ".go": "go",
    ".js": "javascript",
    ".ts": "typescript",
    ".kt": "kotlin",
    ".c": "c",
    ".h": "c",
}

_DEF = {
    "python": re.compile(r"^\s*(async\s+def|def|class)\s+\w+"),
    "go": re.compile(r"^func\s|^type\s+\w+\s+(struct|interface)"),
    "java": re.compile(
        r"^\s*((public|protected|private|static|final|abstract|synchronized|native)\s+)*"
        r"(class|interface|enum|record|[\w<>\[\],.? ]+\s+\w+\s*\()"
    ),
    "javascript": re.compile(r"^\s*(async\s+)?(function\b|class\b|\w+\s*\(.*\)\s*\{|.*=>\s*\{)"),
}
_JAVA_NOT_DEF = re.compile(r"^\s*(return|new|throw|if|for|while|switch|else|case|catch)\b")


@dataclass(frozen=True)
class CodeContext:
    file: str
    line: int
    language: str
    target: str
    window: str  # numbered lines, the target marked with ">>"
    enclosing: list[str]  # outermost first, e.g. ["class Foo", "def bar(self):"]
    is_test_path: bool

    def render(self) -> str:
        scope = " > ".join(self.enclosing) if self.enclosing else "(module level)"
        return (
            f"File: {self.file}  (language: {self.language}"
            f"{', test path' if self.is_test_path else ''})\n"
            f"Flagged line {self.line}: {self.target.strip()}\n"
            f"Enclosing scope: {scope}\n"
            f"```{self.language}\n{self.window}\n```"
        )


def language_for(path: str) -> str:
    return LANG_BY_EXT.get(Path(path).suffix.lower(), "text")


def _enclosing(lines: list[str], idx: int, language: str) -> list[str]:
    """Definitions that contain line idx (0-based), outermost first."""
    pat = _DEF.get(language)
    if pat is None:
        return []
    out: list[str] = []
    if language == "python":
        target_indent = _indent(lines[idx]) if lines[idx].strip() else 10**6
        for i in range(idx - 1, -1, -1):
            ln = lines[i]
            if ln.strip() and pat.match(ln) and _indent(ln) < target_indent:
                out.append(ln.strip()[:120])
                target_indent = _indent(ln)
                if target_indent == 0:
                    break
        return out[::-1]
    # Brace languages: nearest definitions above, tracked by brace depth.
    depth = 0
    for i in range(idx, -1, -1):
        ln = lines[i]
        code = re.sub(r'"(\\.|[^"\\])*"', '""', ln.split("//", 1)[0])
        depth += code.count("}") - code.count("{") if i != idx else 0
        if depth < 0 and pat.match(ln) and not _JAVA_NOT_DEF.match(ln):
            out.append(ln.strip()[:120])
            depth = 0
            if len(out) == 3:
                break
        elif depth < 0:
            depth = 0
    return out[::-1]


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def extract(root: Path, rel_path: str, line: int, radius: int = 12) -> CodeContext | None:
    """Context for `rel_path:line` under `root` (line is 1-based), or None if unreadable."""
    text = read_text(root / rel_path)
    if text is None:
        return None
    lines = text.splitlines()
    if not 1 <= line <= len(lines):
        return None
    idx = line - 1
    lo, hi = max(0, idx - radius), min(len(lines), idx + radius + 1)
    width = len(str(hi))
    window = "\n".join(
        f"{'>>' if i == idx else '  '} {str(i + 1).rjust(width)} | {lines[i].rstrip()[:200]}"
        for i in range(lo, hi)
    )
    language = language_for(rel_path)
    return CodeContext(
        file=rel_path,
        line=line,
        language=language,
        target=lines[idx],
        window=window,
        enclosing=_enclosing(lines, idx, language),
        is_test_path=is_test_path(rel_path),
    )
