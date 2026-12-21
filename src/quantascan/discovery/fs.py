"""File walking, language detection and test-path heuristics shared by all scanners."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    "dist",
    "target",
    ".gradle",
    ".idea",
    ".vscode",
    "site-packages",
    ".eggs",
    "bower_components",
}
MAX_FILE_BYTES = 2_000_000

CODE_EXT = {".py": "python", ".java": "java", ".go": "go"}

_TEST_DIR = re.compile(
    r"(^|/)(tests?|testing|testdata|__tests__|spec|specs|fixtures?|mocks?)(/|$)", re.IGNORECASE
)
_TEST_FILE = re.compile(
    r"(^|/)(test_[^/]*\.py|[^/]*_test\.(py|go)|[^/]*Tests?\.java|Test[^/]*\.java|conftest\.py)$"
)


def iter_files(root: Path) -> Iterator[Path]:
    """Yield regular files under root, skipping vendored/build directories and huge files."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for name in filenames:
            p = Path(dirpath, name)
            try:
                if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
                    yield p
            except OSError:
                continue


def rel(path: Path, root: Path) -> str:
    base = root.parent if root.is_file() else root
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def language_of(path: Path) -> str | None:
    return CODE_EXT.get(path.suffix.lower())


def is_test_path(relpath: str) -> bool:
    return bool(_TEST_DIR.search(relpath) or _TEST_FILE.search(relpath))


def read_text(path: Path) -> str | None:
    """Read a text file; return None for binary-looking content."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")
