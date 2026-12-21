"""Export the dev-split few-shot pool to data/fewshot/dev_examples_v1.jsonl.

The classifier's default configuration retrieves its 4 nearest labelled examples from this pool.
Only dev-split rows are exported (never test). Each entry is the same compact rendering the
evaluation indexed: flagged algorithm, path, enclosing scope and a +-4 line code window.

Usage:  uv run python eval/export_fewshot.py   (after eval/build_classifier_dataset.py)
"""

from __future__ import annotations

import json

from classifier_eval import _ctx, load
from corpus import ROOT

from quantascan.classifier.llm import example_text

OUT = ROOT / "data" / "fewshot" / "dev_examples_v1.jsonl"
LICENSES = {
    "python-ecdsa": "MIT",
    "python-rsa": "Apache-2.0",
    "python-jose": "MIT",
    "bc-java": "MIT (Bouncy Castle Licence)",
    "node-jsonwebtoken": "MIT",
}


def main() -> None:
    rows = load("dev")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as fh:
        for r in rows:
            ctx, _ = _ctx(r, 12)
            fh.write(
                json.dumps(
                    {
                        "id": r["id"],
                        "label": r["label"],
                        "text": example_text(ctx, r["algorithm"]),
                        "source": f"{r['repo']}@{r['commit'][:12]}:{r['file']}:{r['line']}",
                        "license": LICENSES[r["repo"]],
                    }
                )
                + "\n"
            )
    print(f"wrote {len(rows)} examples to {OUT}")


if __name__ == "__main__":
    main()
