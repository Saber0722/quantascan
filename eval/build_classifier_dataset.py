"""Build the Phase 2 classifier dataset from the quantum-safe-auditor hand labels.

Each record is one candidate the baseline's regex scanner raised, with its hand label
(TP / FP-Context / FP-Safe / FP-Test) and the code around it in today's upstream checkout.

Sources
  sample     labeling_sample_HandLabeled.csv   602 rows, 5 repos (the paper's headline set)
  spotcheck  bc_java_spot_check_HandLabeled.csv 50 bc-java rows (one overlaps the sample)

Split (fixed seed): every spotcheck row plus a label x repo stratified 20% of the sample form
the *dev* set (prompt development, few-shot pool). The remaining sample rows are the held-out
*test* set; nothing is tuned on them.

What is deliberately NOT kept for the classifier: the baseline's `context` column (its own
Claude commentary), `confidence`, `severity` and `notes`. `baseline_is_test` is kept only to
reproduce the baseline's own numbers.

Usage:  uv run python eval/build_classifier_dataset.py
Output: data/datasets/classifier_v1.jsonl
"""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter, defaultdict

from corpus import CORPUS, ROOT, SAMPLE, SPOTCHECK, checkout, read_rows, relocate

from quantascan.classifier.context import extract
from quantascan.discovery.engine import scan

OUT = ROOT / "data" / "datasets" / "classifier_v1.jsonl"
DEV_FRACTION = 0.20
SEED = 42
WINDOW = 2  # Phase 1 finding within +-2 lines counts as "QuantaScan flagged it"


def row_id(r: dict[str, str]) -> str:
    key = f"{r['repo']}:{r['file_path']}:{r['line']}:{r['algorithm']}"
    return hashlib.sha1(key.encode()).hexdigest()[:12]


def stratified_dev(rows: list[dict], frac: float, seed: int) -> set[str]:
    strata: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        strata[(r["label"], r["repo"])].append(r)
    rng = random.Random(seed)
    dev: set[str] = set()
    for key in sorted(strata):
        group = sorted(strata[key], key=lambda r: r["id"])
        rng.shuffle(group)
        dev.update(r["id"] for r in group[: round(len(group) * frac)])
    return dev


def main() -> None:
    sample = read_rows(SAMPLE)
    sample_keys = {(r["repo"], r["file_path"], r["line"]) for r in sample}
    spot = [
        r for r in read_rows(SPOTCHECK) if (r["repo"], r["file_path"], r["line"]) not in sample_keys
    ]
    for r in sample:
        r["source"] = "sample"
    for r in spot:
        r["source"] = "spotcheck"
    rows = sample + spot
    for r in rows:
        r["id"] = row_id(r)
    assert len({r["id"] for r in rows}) == len(rows), "duplicate ids"

    paths: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        paths[r["repo"]].add(r["file_path"])
    commits = {repo: checkout(repo, p) for repo, p in paths.items()}

    flagged: dict[str, dict[str, set[int]]] = {}
    for repo in paths:
        idx: dict[str, set[int]] = defaultdict(set)
        for f in scan(CORPUS / repo).findings:
            for ln in range(f.line, (f.end_line or f.line) + 1):
                idx[f.file].add(ln)
        flagged[repo] = idx

    dev = stratified_dev(sample, DEV_FRACTION, SEED) | {r["id"] for r in spot}

    records, missing = [], []
    for r in rows:
        root = CORPUS / r["repo"]
        loc = relocate(root / r["file_path"], int(r["line"]), r["code_snippet"])
        ctx = extract(root, r["file_path"], loc, radius=15) if loc else None
        if ctx is None:
            missing.append(r["id"])
            continue
        near = flagged[r["repo"]].get(r["file_path"], set())
        records.append(
            {
                "id": r["id"],
                "source": r["source"],
                "split": "dev" if r["id"] in dev else "test",
                "repo": r["repo"],
                "commit": commits[r["repo"]],
                "file": r["file_path"],
                "line_labelled": int(r["line"]),
                "line": loc,
                "language": ctx.language,
                "algorithm": r["algorithm"],
                "label": r["label"],
                "baseline_is_test": r["is_test_code"].upper() == "TRUE",
                "qs_test_path": ctx.is_test_path,
                "qs_flagged": any(loc + d in near for d in range(-WINDOW, WINDOW + 1)),
                "snippet": r["code_snippet"],
            }
        )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")

    print(f"records: {len(records)}  unlocated: {len(missing)} {missing[:5]}")
    print("by split x label:", dict(Counter((x["split"], x["label"]) for x in records)))
    print("by split x source:", dict(Counter((x["split"], x["source"]) for x in records)))
    agree = Counter((x["label"] == "FP-Test", x["qs_test_path"]) for x in records)
    print("FP-Test vs our test-path heuristic (is FP-Test, is test path):", dict(agree))
    (ROOT / "eval" / "results").mkdir(parents=True, exist_ok=True)
    (ROOT / "eval" / "results" / "classifier_dataset_commits.json").write_text(
        json.dumps(commits, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
