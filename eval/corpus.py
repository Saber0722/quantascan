"""Shared helpers for the quantum-safe-auditor benchmark (arXiv 2604.00560).

The labelled rows point at forks (AnimeshShaw/*) that no longer exist, so we check out the
upstream repositories at the last commit before the paper's cut-off and relocate each row by its
code snippet. Clones are blobless + sparse (only labelled files), under data/corpus/baseline.
"""

from __future__ import annotations

import csv
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "data/external/repos/quantum-safe-auditor/evaluation/paper1"
SAMPLE = PAPER / "labeling_sample_HandLabeled.csv"
SPOTCHECK = PAPER / "bc_java_spot_check_HandLabeled.csv"
CORPUS = ROOT / "data" / "corpus" / "baseline"
CUTOFF = "2026-03-31"

UPSTREAM = {
    "python-ecdsa": "https://github.com/tlsfuzzer/python-ecdsa.git",
    "python-rsa": "https://github.com/sybrenstuvel/python-rsa.git",
    "python-jose": "https://github.com/mpdavis/python-jose.git",
    "bc-java": "https://github.com/bcgit/bc-java.git",
    "node-jsonwebtoken": "https://github.com/auth0/node-jsonwebtoken.git",
}
SHALLOW = {"bc-java": "2025-06-01"}  # very long history; blobless clone is still slow


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def checkout(repo: str, paths: set[str]) -> str:
    """Sparse-checkout `paths` of `repo` at the last commit before CUTOFF; return the SHA."""
    dest = CORPUS / repo
    if not dest.exists():
        CORPUS.mkdir(parents=True, exist_ok=True)
        print(f"[clone] {repo}")
        shallow = [f"--shallow-since={SHALLOW[repo]}"] if repo in SHALLOW else []
        git("clone", "--filter=blob:none", "--no-checkout", *shallow, UPSTREAM[repo], str(dest))
    commit = git("rev-list", "-1", f"--before={CUTOFF}", "HEAD", cwd=dest)
    git("sparse-checkout", "set", "--no-cone", *sorted(paths), cwd=dest)
    git("checkout", "-q", commit, cwd=dest)
    return commit


def relocate(path: Path, line: int, snippet: str) -> int | None:
    """Line in today's checkout that matches the labelled snippet, nearest to the old line."""
    if not path.exists():
        return None
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    snip = " ".join(snippet.split())
    if not snip:
        return None
    cands = [
        i + 1
        for i, ln in enumerate(lines)
        if snip in " ".join(ln.split()) or (len(ln.strip()) > 8 and " ".join(ln.split()) in snip)
    ]
    if not cands:
        return None
    return min(cands, key=lambda c: abs(c - line))
