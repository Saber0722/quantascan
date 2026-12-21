"""Fetch external benchmarks and reference documents into data/external/.

Usage:  uv run python scripts/fetch_external.py

Sources
- quantum-safe-auditor (MIT): 602-instance labelled ground truth behind the 71.98%
  precision baseline (arXiv 2604.00560). Primary benchmark for O2.
- shorbreak (Apache-2.0): 107-label corpus incl. configs/certs/deps. Recall check for O1.
- CryptoAPI-Bench: Java crypto-misuse unit cases; extra negatives / hard cases.
- NIST FIPS 203/204/205 + IR 8547: retrieval corpus for the LLM classifier.
"""

from __future__ import annotations

import subprocess
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "data" / "external"

REPOS = {
    "quantum-safe-auditor": "https://github.com/AnimeshShaw/quantum-safe-auditor.git",
    "shorbreak": "https://github.com/alissonpelizaro/shorbreak.git",
    "CryptoAPI-Bench": "https://github.com/CryptoAPI-Bench/CryptoAPI-Bench.git",
}

DOCS = {
    "NIST.FIPS.203.pdf": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf",
    "NIST.FIPS.204.pdf": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf",
    "NIST.FIPS.205.pdf": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf",
    "NIST.IR.8547.ipd.pdf": "https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf",
}


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


def main() -> None:
    (EXT / "repos").mkdir(parents=True, exist_ok=True)
    (EXT / "nist").mkdir(parents=True, exist_ok=True)
    lines = [f"# fetched {date.today().isoformat()}"]

    for name, url in REPOS.items():
        dest = EXT / "repos" / name
        if dest.exists():
            print(f"[skip] {name} already cloned")
        else:
            print(f"[clone] {name}")
            try:
                git("clone", "--depth", "1", url, str(dest))
            except subprocess.CalledProcessError as exc:
                print(f"  !! failed: {exc.stderr.strip()}")
                continue
        lines.append(f"{name}\t{url}\t{git('rev-parse', 'HEAD', cwd=dest)}")

    for fname, url in DOCS.items():
        dest = EXT / "nist" / fname
        if dest.exists():
            print(f"[skip] {fname}")
        else:
            print(f"[download] {fname}")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "quantascan-fetch/0.1"})
                with urllib.request.urlopen(req, timeout=120) as r:
                    dest.write_bytes(r.read())
            except Exception as exc:  # noqa: BLE001
                print(f"  !! failed: {exc}")
                continue
        lines.append(f"{fname}\t{url}\t{dest.stat().st_size} bytes")

    (EXT / "SOURCES.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nWrote {EXT / 'SOURCES.tsv'}")


if __name__ == "__main__":
    main()
