# QuantaScan

LLM-augmented cryptographic discovery and quantum-risk prioritisation for post-quantum migration
(Capstone Project-II, B.Tech AI & ML, Woxsen University).

QuantaScan finds quantum-vulnerable cryptography (RSA, ECC, DH, DSA, …) in Python, Java and Go
code, dependencies, configuration files and certificates. It then:

1. filters false positives with deterministic rules plus a **local LLM** (Ollama) shown similar
   labelled examples,
2. rates how exposed each code finding is from a **CodeQL call graph**,
3. maps every finding to its NIST post-quantum replacement with citations retrieved from
   FIPS 203/204/205 and IR 8547, and (Phase 3) ranks findings with a **Mosca-inequality risk
   score** and emits a **CycloneDX CBOM**.

New to the project? Start with [docs/PROJECT_OVERVIEW.md](docs/PROJECT_OVERVIEW.md).

## Project phases

| Phase | Scope | Objective |
|---|---|---|
| 1 | Literature + baseline replication, discovery engine (Semgrep + CodeQL, deps, configs, X.509) | O1 |
| 2 | Labelled dataset, RAG over NIST FIPS, local-LLM context classifier, evaluation | O2 |
| 3 | Mosca risk score + validation, CBOM, migration report, Streamlit dashboard, CI action, report | O3, O4 |

## Layout

```
src/quantascan/
  cli.py            Typer CLI (`quantascan ...`)
  config.py         settings (env-overridable), CodeQL env workaround
  discovery/        Semgrep runner, dependency/config/certificate scanners
  classifier/       context classifier (rules + Ollama), lexical analysis, retrieval stores
  reachability/     CodeQL call-graph exposure
  risk/, cbom/      Phase 3 (Mosca score, CycloneDX CBOM): not built yet
  dashboard/        Streamlit app
rules/semgrep/      custom Semgrep rules per language
queries/codeql/     QL queries for functions and call edges (Python, Java, Go)
data/fewshot/       labelled dev-split examples the classifier retrieves (committed)
data/external/      fetched benchmarks + NIST PDFs (git-ignored; see scripts/fetch_external.py)
data/corpus/        benchmark repos checked out for evaluation (git-ignored)
demo/               fictional payments-service used for demos
eval/               evaluation scripts + results
tests/              pytest suite; tests/fixtures holds small vulnerable/safe samples
```

## Environment

| Component | Version | Location |
|---|---|---|
| Python (uv-managed) | 3.12.12 | `.venv/` |
| Semgrep | 1.190 | `uv tool` (isolated; called as subprocess) |
| CodeQL bundle | 2.27.7 | `F:\Dev\codeql-bundle\codeql` (on user PATH) |
| Go | 1.27.5 | `F:\Dev\Go` (for CodeQL Go extraction) |
| Java (Temurin) | 17 | pre-installed |
| Ollama | 0.40.25 | `F:\Dev\Ollama`, models in `F:\Dev\ollama-models` (`OLLAMA_MODELS`) |
| Models | `qwen3:8b` (classifier), `qwen2.5-coder:7b` (comparison), `nomic-embed-text` (embeddings) | |

GPU: RTX 4060 Laptop, 8 GB VRAM: all chosen models fit fully on GPU at Q4.

## Setup

```powershell
uv sync                                   # create .venv and install deps
uv tool install semgrep                   # isolated Semgrep
uv run python scripts/fetch_external.py   # benchmarks + NIST PDFs -> data/external
uv run quantascan doctor                  # verify tools + models
uv run pytest
```

Ollama must be running (`ollama serve`, or the Ollama tray app) with
`OLLAMA_MODELS=F:\Dev\ollama-models`.

## Usage

```powershell
uv run quantascan index-nist                       # once: embed the NIST PDFs (≈40 s)
uv run quantascan scan demo/payments-service --classify --reach --guidance -o out/report.json
uv run quantascan dashboard                        # dark-themed UI on http://localhost:8501
```

`--classify` runs the context classifier (test-path and comment rules, then `qwen3:8b` via
Ollama), `--reach` rates each code finding's exposure from a CodeQL call graph, `--guidance`
cites NIST passages for each replacement, `--drop-fp` keeps only findings judged genuine.

If CodeQL or Go were installed after your terminal opened, set
`$env:QS_EXTRA_PATH = "F:\Dev\codeql-bundle\codeql;F:\Dev\Go\bin"` before launching.
`demo/payments-service` is a fictional polyglot service built for demos.

## Benchmarks

- **quantum-safe-auditor** (MIT, arXiv 2604.00560): 602 hand-labelled findings
  (`evaluation/paper1/labeling_sample_HandLabeled.csv`). Baseline: precision 0.7198, recall 1.0.
  Note: its 188 test-code false positives are *excluded* from that precision denominator;
  counting them gives ≈0.495. We report both.
- **shorbreak** (Apache-2.0): 107-label corpus incl. configs, certs and dependency manifests;
  recall check for the discovery engine.
- **CryptoAPI-Bench**: Java crypto-API cases, used as extra hard negatives.

## Known machine quirks

- The Windows `py` launcher defaults to a removed Python 3.11, which breaks CodeQL's Python
  extractor. `quantascan.config.codeql_env()` sets
  `CODEQL_EXTRACTOR_PYTHON_OPTION_PYTHON_EXECUTABLE_NAME=python` to bypass it.
