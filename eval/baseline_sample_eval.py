"""Compare QuantaScan discovery with the quantum-safe-auditor labelled sample (arXiv 2604.00560).

The sample has 602 hand-labelled findings produced by the baseline's regex scanner:
TP 298, FP-Test 188, FP-Context 110, FP-Safe 6. The forks it scanned (AnimeshShaw/*) are gone,
so we check out the upstream repositories at the last commit before 2026-03-31 and relocate each
labelled row by its code snippet (nearest occurrence to the recorded line).

Question answered: on the *same locations*, which rows does QuantaScan's AST-based discovery
flag? Ideal: flag every TP, flag no FP-Context / FP-Safe. FP-Test rows are expected to be
flagged (filtering test code is the classifier's job in Phase 2) and are reported separately.

Usage:  uv run python eval/baseline_sample_eval.py
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict

from corpus import CORPUS, ROOT, SAMPLE, checkout, read_rows, relocate

from quantascan.discovery.engine import scan

OUT = ROOT / "eval" / "results"
WINDOW = 2  # line tolerance between labelled line and our finding
SCOPE = {"python-ecdsa", "python-rsa", "python-jose", "bc-java"}  # JS is out of scope


def main() -> dict:
    rows = [r for r in read_rows(SAMPLE) if r["repo"] in SCOPE]
    by_repo: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        by_repo[r["repo"]].add(r["file_path"])

    commits = {repo: checkout(repo, paths) for repo, paths in by_repo.items()}

    flagged_at: dict[str, dict[str, set[int]]] = {}
    for repo in by_repo:
        report = scan(CORPUS / repo)
        idx: dict[str, set[int]] = defaultdict(set)
        for f in report.findings:
            for ln in range(f.line, (f.end_line or f.line) + 1):
                idx[f.file].add(ln)
        flagged_at[repo] = idx

    stats: dict[str, Counter] = defaultdict(Counter)
    per_alg: dict[str, Counter] = defaultdict(Counter)
    unlocated = 0
    for r in rows:
        label = r["label"]
        loc = relocate(CORPUS / r["repo"] / r["file_path"], int(r["line"]), r["code_snippet"])
        if loc is None:
            unlocated += 1
            stats[label]["unlocated"] += 1
            continue
        lines = flagged_at[r["repo"]].get(r["file_path"], set())
        hit = any(loc + d in lines for d in range(-WINDOW, WINDOW + 1))
        stats[label]["located"] += 1
        stats[label]["flagged"] += int(hit)
        if label == "TP":
            per_alg[r["algorithm"]]["located"] += 1
            per_alg[r["algorithm"]]["flagged"] += int(hit)

    def frac(lbl: str) -> float:
        s = stats[lbl]
        return round(s["flagged"] / s["located"], 4) if s["located"] else 0.0

    tp, fpc, fps, fpt = (stats[x]["flagged"] for x in ("TP", "FP-Context", "FP-Safe", "FP-Test"))
    result = {
        "upstream_commits": commits,
        "rows_in_scope": len(rows),
        "rows_unlocated": unlocated,
        "by_label": {k: dict(v) for k, v in stats.items()},
        "tp_recall": frac("TP"),
        "fp_context_flag_rate": frac("FP-Context"),
        "fp_safe_flag_rate": frac("FP-Safe"),
        "fp_test_flag_rate": frac("FP-Test"),
        "precision_excl_test": round(tp / (tp + fpc + fps), 4) if tp + fpc + fps else 0.0,
        "precision_incl_test": round(tp / (tp + fpc + fps + fpt), 4)
        if tp + fpc + fps + fpt
        else 0.0,
        "tp_recall_by_algorithm": {
            a: f"{c['flagged']}/{c['located']}" for a, c in sorted(per_alg.items())
        },
        "baseline": {"precision_excl_test": 0.7198, "recall": 1.0},
        "window_lines": WINDOW,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "baseline_sample_eval.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "upstream_commits"}, indent=2))
    return result


if __name__ == "__main__":
    main()
