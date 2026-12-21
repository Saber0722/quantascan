"""Evaluate the context classifier on the quantum-safe-auditor labelled candidates (O2).

The baseline keeps every candidate its regex scanner raises; its paper reports precision 0.7198
with test findings left out of the denominator. Here every configuration filters the *same*
candidates, so precision/recall are directly comparable:

  positive class = gold TP; a candidate is kept when the classifier says TP
  precision = gold TP among kept / kept        recall = kept gold TP / all gold TP

Predictions are cached per configuration in eval/results/classifier/<tag>.jsonl, so reruns
resume. Few-shot examples come only from the dev split; on dev the row itself is excluded.

Usage:
  uv run python eval/classifier_eval.py --split test --config rules --config hybrid
  uv run python eval/classifier_eval.py --list
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from collections import Counter
from dataclasses import asdict, replace

from corpus import CORPUS, ROOT

from quantascan.classifier.context import extract
from quantascan.classifier.knowledge import ExampleStore
from quantascan.classifier.lexical import role_of
from quantascan.classifier.llm import LABELS, ClassifierConfig, ContextClassifier, example_text
from quantascan.discovery.fs import read_text

DATASET = ROOT / "data" / "datasets" / "classifier_v1.jsonl"
RESULTS = ROOT / "eval" / "results" / "classifier"
CODER, QWEN3 = "qwen2.5-coder:7b", "qwen3:8b"

# name -> config. "hybrid" = rules short-circuit, LLM decides the remaining code lines.
CONFIGS: dict[str, ClassifierConfig] = {
    "rules": ClassifierConfig(use_llm=False, k_examples=0),
    "llm-only-coder": ClassifierConfig(
        model=CODER, test_rule=False, lexical_rule=False, lexical_hint=False, k_examples=0
    ),
    "llm-only-qwen3": ClassifierConfig(
        model=QWEN3, test_rule=False, lexical_rule=False, lexical_hint=False, k_examples=0
    ),
    "llm-hint-coder": ClassifierConfig(model=CODER, lexical_rule=False, k_examples=0),
    "llm-hint-qwen3": ClassifierConfig(model=QWEN3, lexical_rule=False, k_examples=0),
    "hybrid-coder": ClassifierConfig(model=CODER, k_examples=0),
    "hybrid-qwen3": ClassifierConfig(model=QWEN3, k_examples=0),
    "hybrid-coder-fs4": ClassifierConfig(model=CODER, k_examples=4),
    "hybrid-qwen3-fs4": ClassifierConfig(model=QWEN3, k_examples=4),
    "hybrid-coder-fs4-nist2": ClassifierConfig(model=CODER, k_examples=4, k_nist=2),
    "hybrid-qwen3-fs4-nist2": ClassifierConfig(model=QWEN3, k_examples=4, k_nist=2),
    "llm-only-coder-fs4": ClassifierConfig(
        model=CODER, test_rule=False, lexical_rule=False, lexical_hint=False, k_examples=4
    ),
}


def load(split: str | None) -> list[dict]:
    rows = [json.loads(x) for x in DATASET.read_text(encoding="utf-8").splitlines() if x]
    return [r for r in rows if split in (None, "all") or r["split"] == split]


def _ctx(r: dict, radius: int):
    root = CORPUS / r["repo"]
    ctx = extract(root, r["file"], r["line"], radius=radius)
    text = read_text(root / r["file"]) or ""
    return ctx, role_of(text, ctx.language, r["line"])


def index_examples(dev: list[dict], store: ExampleStore) -> None:
    items = []
    for r in dev:
        ctx, _ = _ctx(r, 12)
        items.append((r["id"], example_text(ctx, r["algorithm"]), r["label"]))
    store.reset()
    store.add(items)


def run(name: str, cfg: ClassifierConfig, rows: list[dict], store: ExampleStore | None) -> dict:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{name}.jsonl"
    done: dict[str, dict] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            done[rec["id"]] = rec
    clf = ContextClassifier(cfg, examples=store)
    todo = [r for r in rows if r["id"] not in done]
    t0 = time.perf_counter()
    with path.open("a", encoding="utf-8") as fh:
        for i, r in enumerate(todo, 1):
            ctx, role = _ctx(r, cfg.radius)
            v = clf.classify(ctx, r["algorithm"], role, exclude_examples={r["id"]})
            rec = {"id": r["id"], "role": role, **asdict(v)}
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            done[r["id"]] = rec
            if i % 25 == 0 or i == len(todo):
                rate = (time.perf_counter() - t0) / i
                print(f"  [{name}] {i}/{len(todo)}  {rate:.2f}s/row", file=sys.stderr)
    return {r["id"]: done[r["id"]] for r in rows}


def _prf(gold: list[bool], pred: list[bool]) -> dict:
    tp = sum(g and p for g, p in zip(gold, pred, strict=True))
    fp = sum(p and not g for g, p in zip(gold, pred, strict=True))
    fn = sum(g and not p for g, p in zip(gold, pred, strict=True))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": prec, "recall": rec, "f1": f1}


def _bootstrap(gold: list[bool], pred: list[bool], n: int = 2000, seed: int = 0) -> dict:
    rng = random.Random(seed)
    idx = range(len(gold))
    stats = {"precision": [], "f1": []}
    for _ in range(n):
        s = [rng.choice(idx) for _ in idx]
        m = _prf([gold[i] for i in s], [pred[i] for i in s])
        stats["precision"].append(m["precision"])
        stats["f1"].append(m["f1"])
    out = {}
    for k, v in stats.items():
        v.sort()
        out[k] = [round(v[int(0.025 * n)], 4), round(v[int(0.975 * n)], 4)]
    return out


def _macro_f1(gold: list[str], pred: list[str]) -> float:
    f1s = []
    for lab in LABELS:
        m = _prf([g == lab for g in gold], [p == lab for p in pred])
        if any(g == lab for g in gold):
            f1s.append(m["f1"])
    return sum(f1s) / len(f1s)


def score(rows: list[dict], preds: dict[str, dict]) -> dict:
    gold_lab = [r["label"] for r in rows]
    pred_lab = [preds[r["id"]]["label"] for r in rows]
    gold = [g == "TP" for g in gold_lab]
    keep = [p == "TP" for p in pred_lab]
    no_test = [i for i, r in enumerate(rows) if r["label"] != "FP-Test"]
    m_all = _prf(gold, keep)
    m_nt = _prf([gold[i] for i in no_test], [keep[i] for i in no_test])
    conf = Counter(zip(gold_lab, pred_lab, strict=True))
    llm = [p for p in preds.values() if p["stage"].startswith("llm")]
    lat = [p["latency_s"] for p in llm if p["latency_s"]]
    return {
        "n": len(rows),
        "keep_metrics": {k: round(v, 4) if isinstance(v, float) else v for k, v in m_all.items()},
        "keep_metrics_excl_test_rows": {
            k: round(v, 4) if isinstance(v, float) else v for k, v in m_nt.items()
        },
        "ci95": _bootstrap(gold, keep),
        "accuracy_4class": round(
            sum(g == p for g, p in zip(gold_lab, pred_lab, strict=True)) / len(rows), 4
        ),
        "macro_f1_4class": round(_macro_f1(gold_lab, pred_lab), 4),
        "confusion": {f"{g}->{p}": c for (g, p), c in sorted(conf.items())},
        "stages": dict(Counter(p["stage"] for p in preds.values())),
        "llm_calls": len(llm),
        "llm_errors": sum(p["stage"] == "llm-error" for p in preds.values()),
        "latency_mean_s": round(statistics.mean(lat), 3) if lat else None,
        "latency_p95_s": round(sorted(lat)[int(0.95 * (len(lat) - 1))], 3) if lat else None,
    }


def baseline(rows: list[dict]) -> dict:
    """The regex baseline keeps everything (recall 1.0 by construction)."""
    labs = Counter(r["label"] for r in rows)
    tp = labs["TP"]
    ctx = labs["FP-Context"] + labs["FP-Safe"]
    return {
        "precision_paper_style_excl_test": round(tp / (tp + ctx), 4),
        "precision_incl_test": round(tp / len(rows), 4),
        "recall": 1.0,
        "f1_incl_test": round(2 * (tp / len(rows)) / (1 + tp / len(rows)), 4),
        "labels": dict(labs),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["dev", "test", "all"])
    ap.add_argument("--config", action="append", default=[])
    ap.add_argument("--limit", type=int, default=0, help="first N rows only (smoke runs)")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    if args.list:
        for k, v in CONFIGS.items():
            print(f"{k:28} {v.tag()}")
        return

    rows = load(args.split)
    if args.limit:
        rows = rows[: args.limit]
    names = args.config or ["rules"]
    store = None
    if any(CONFIGS[n].k_examples for n in names):
        store = ExampleStore()
        index_examples(load("dev"), store)

    summary_path = RESULTS / f"summary_{args.split}.json"
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else {}
    summary["baseline"] = baseline(rows)
    for name in names:
        cfg = CONFIGS[name]
        print(f"== {name} ({cfg.tag()}) on {len(rows)} {args.split} rows", file=sys.stderr)
        sub = args.split if not args.limit else f"{args.split}-smoke"
        preds = run(f"{name}__{sub}", cfg, rows, store)
        summary[name] = {"config": asdict(replace(cfg)), **score(rows, preds)}
        s = summary[name]
        print(
            f"   P={s['keep_metrics']['precision']:.4f} R={s['keep_metrics']['recall']:.4f} "
            f"F1={s['keep_metrics']['f1']:.4f}  P(excl test rows)="
            f"{s['keep_metrics_excl_test_rows']['precision']:.4f}  macroF1={s['macro_f1_4class']}"
            f"  llm={s['llm_calls']} err={s['llm_errors']} lat={s['latency_mean_s']}",
            file=sys.stderr,
        )
    if not args.limit:
        summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"baseline": summary["baseline"]}, indent=2))


if __name__ == "__main__":
    main()
