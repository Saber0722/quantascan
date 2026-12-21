"""Score QuantaScan discovery against the shorbreak labelled corpus (O1 recall check).

Ground truth = inline `expect: A, B` comments + bench/expected.yaml. We only score files in
languages/formats QuantaScan supports (Python, Java, Go, configs, certs, manifests) and only
labels that name a quantum-vulnerable or weak primitive (PQC/AES/SHA-2 labels are "safe": a
finding on such a line is a false positive).

Usage:  uv run python eval/shorbreak_eval.py [--verbose]
"""

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

from quantascan.discovery.engine import scan

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "data" / "external" / "repos" / "shorbreak" / "bench"
CORPUS = BENCH / "testdata" / "corpus"
OUT = ROOT / "eval" / "results"

UNSUPPORTED_DIRS = ("c/", "csharp/", "js/")
UNSUPPORTED_FILES = ("negatives/ui.tsx", "deps/package.json")  # JS/npm not in scope

SAFE = re.compile(
    r"^(AES|SHA-2\d\d|SHA-3.*|ML-KEM.*|ML-DSA.*|SLH-DSA.*|X25519MLKEM768|"
    r"@noble/post-quantum)$"
)
_EXPECT = re.compile(r"expect:\s*(.+?)\s*(?:-->|\*/)?\s*$")

# label equivalence: shorbreak "EC" (keygen) vs our EC/ECDSA/ECDH
EQUIV = {
    "EC": {"EC", "ECDSA", "ECDH"},
    "ECDSA": {"ECDSA", "EC"},
    "ECDH": {"ECDH", "EC"},
}


def in_scope(rel: str) -> bool:
    return not rel.startswith(UNSUPPORTED_DIRS) and rel not in UNSUPPORTED_FILES


def load_truth() -> dict[tuple[str, int], set[str]]:
    truth: dict[tuple[str, int], set[str]] = defaultdict(set)
    for p in CORPUS.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(CORPUS).as_posix()
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            m = _EXPECT.search(line)
            if m and ("#" in line or "//" in line or "<!--" in line):
                truth[(rel, i)] |= {x.strip() for x in m.group(1).split(",") if x.strip()}
    data = yaml.safe_load((BENCH / "expected.yaml").read_text(encoding="utf-8"))
    for rel, lines in (data.get("files") or {}).items():
        for line, labels in lines.items():
            truth[(rel, int(line))] |= set(labels)
    return {k: v for k, v in truth.items() if in_scope(k[0])}


def matches(label: str, primitive: str) -> bool:
    return (
        primitive == label
        or primitive in EQUIV.get(label, set())
        or (primitive.replace("_", "-").lower() == label.replace("_", "-").lower())
    )


def main(verbose: bool = False) -> dict:
    truth = load_truth()
    report = scan(CORPUS)
    findings = [f for f in report.findings if in_scope(f.file)]

    vulnerable = {(k, lbl) for k, lbls in truth.items() for lbl in lbls if not SAFE.match(lbl)}
    matched_labels: set[tuple] = set()
    fps = []
    for f in findings:
        key = (f.file, f.line)
        hit = [
            lbl
            for lbl in truth.get(key, set())
            if not SAFE.match(lbl) and matches(lbl, f.primitive)
        ]
        if hit:
            matched_labels |= {(key, lbl) for lbl in hit}
        else:
            fps.append(f)
    fns = sorted(vulnerable - matched_labels)
    tp = len(matched_labels)
    precision = (len(findings) - len(fps)) / len(findings) if findings else 0.0
    recall = tp / len(vulnerable) if vulnerable else 0.0
    result = {
        "labels_in_scope": len(vulnerable),
        "findings_in_scope": len(findings),
        "tp_labels": tp,
        "fn_labels": len(fns),
        "fp_findings": len(fps),
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "false_negatives": [f"{k[0]}:{k[1]} {lbl}" for k, lbl in fns],
        "false_positives": [f"{f.file}:{f.line} {f.vuln_class.value} {f.primitive}" for f in fps],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "shorbreak_eval.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"labels in scope: {len(vulnerable)}   findings in scope: {len(findings)}")
    print(f"recall    = {recall:.3f}  ({tp}/{len(vulnerable)})")
    print(f"precision = {precision:.3f}  ({len(findings) - len(fps)}/{len(findings)})")
    if verbose or fns:
        print("\nFalse negatives:")
        for x in result["false_negatives"]:
            print("  ", x)
    if verbose or fps:
        print("\nFalse positives:")
        for x in result["false_positives"]:
            print("  ", x)
    return result


if __name__ == "__main__":
    main(verbose="--verbose" in sys.argv)
