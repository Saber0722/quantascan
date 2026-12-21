# QuantaScan: project overview

A plain-language guide to what this project is, what it does today, and how to run it. Read
this first; the [README](../README.md) has the short reference version.

---

## 1. The problem in one paragraph

Almost all banking, payment and identity systems rely on **RSA, elliptic-curve cryptography
(ECC) and Diffie-Hellman**. A large enough quantum computer running **Shor's algorithm** breaks
all three. Attackers can already record encrypted traffic today and decrypt it later
("harvest now, decrypt later"). NIST's transition plan (IR 8547) deprecates these algorithms
from **2030** and disallows them from **2035**. NIST has already published the post-quantum
replacements: **ML-KEM** (FIPS 203) for key exchange and encryption, and **ML-DSA** (FIPS 204)
and **SLH-DSA** (FIPS 205) for signatures. Migration cannot start until an organisation knows
*where* its vulnerable cryptography is. Existing scanners mostly pattern-match, so they also
flag comments, tests and harmless uses, and they don't say which findings matter most.

## 2. What QuantaScan is

A tool that scans a software project and produces a **prioritised inventory of
quantum-vulnerable cryptography**. For every finding it answers four questions:

| Question | How QuantaScan answers it |
|---|---|
| **Where** is vulnerable crypto used? | Discovery engine: code, config files, certificates, dependencies |
| **Is it real?** (not a comment, a test, or a non-security use) | Context classifier: rules plus a local LLM |
| **How exposed is it?** (reachable from a web handler, or dead code?) | CodeQL call-graph analysis |
| **What should replace it?** | Mapping to the NIST post-quantum standard, with cited NIST pages |

Everything runs **locally**. The language models run on your own GPU through Ollama, so no
source code is sent anywhere.

It is our Capstone Project II (B.Tech AI & ML, Woxsen University), domain AI/ML × Cybersecurity.

## 3. Objectives and where we stand

| # | Objective (from the proposal) | Status |
|---|---|---|
| **O1** | Discovery engine for Python, Java and Go that detects ≥15 classes of quantum-vulnerable primitives across code, dependencies, configs and certificates | **Done**: 21 classes |
| **O2** | LLM context classifier with precision ≥90% and recall ≥95% on a public labelled benchmark (baseline: 72% precision) | **Met** on the held-out test split: precision 0.954, recall 0.954 |
| **O3** | Mosca-inequality risk score, validated on ≥5 open-source fintech repositories | Phase 3, not started |
| **O4** | CycloneDX CBOM and migration report mapping every finding to ML-KEM / ML-DSA / SLH-DSA | Replacement mapping and NIST citations done; CBOM and report are Phase 3 |

Phases 1 and 2 are complete. Phase 3 (risk score, CBOM, CI integration) is next.

## 4. How it works

```mermaid
flowchart LR
    R[Repository<br/>code, configs,<br/>certs, manifests] --> D[1 Discovery<br/>Semgrep + parsers]
    D --> X[2 Reachability<br/>CodeQL call graph]
    X --> C[3 Context classifier<br/>rules, then qwen3:8b<br/>+ 4 similar examples]
    C --> G[4 NIST guidance<br/>retrieval over<br/>FIPS 203/204/205, IR 8547]
    G --> O[Report<br/>JSON, CLI, dashboard]
    O -.Phase 3.-> M[Mosca risk score<br/>CycloneDX CBOM]
```

### Stage 1: Discovery (`src/quantascan/discovery/`)

Finds every place vulnerable cryptography *might* be used.

- **Code** (Python, Java, Go): 54 custom **Semgrep** rules in `rules/semgrep/`. Semgrep matches
  on the syntax tree, not on text, so it ignores comments, follows import aliases, and resolves
  algorithm names stored in variables or constants (e.g. `Cipher.getInstance(ALG)` where
  `ALG = "RSA/ECB/PKCS1Padding"`).
- **Config files**: nginx, Apache, HAProxy, sshd, OpenVPN, IPsec, WireGuard, YAML/properties,
  Terraform, `java.security`. Settings that *disable* an algorithm (`!RC4`, `-TLSv1`) are
  correctly ignored.
- **Certificates and keys**: PEM blocks anywhere (even inside YAML or code strings), DER
  certificates, SSH public keys. Post-quantum keys (ML-DSA, ML-KEM) are recognised and skipped.
- **Dependencies**: `requirements.txt`, `pyproject.toml`, Maven, Gradle, `go.mod`. For example,
  a Go version before 1.24 is flagged because its TLS has no post-quantum key exchange by default.

It covers 21 vulnerability classes (`src/quantascan/taxonomy.py`): RSA key generation,
encryption and signatures; EC keys, ECDSA and ECDH; EdDSA and X25519; DH, DSA, ElGamal;
classical JWT algorithms; classical TLS key exchange and legacy TLS versions; SSH; certificate
keys; private-key material; AES-128; weak symmetric ciphers; weak hashes; and crypto
dependencies. Each class has a threat type (Shor or Grover), a severity, and its NIST
replacement.

### Stage 2: Reachability (`src/quantascan/reachability/`, `queries/codeql/`)

Answers: *can an attacker actually reach this code?* **CodeQL** builds a database of the
project. Two small queries per language list every function, marking entry points, and every
call between functions. A breadth-first search from the entry points then gives each code
finding an **exposure** level:

| Exposure | Meaning |
|---|---|
| `handler` | reachable from a web route or request handler (`@app.route`, `@GetMapping`, Go `http.ResponseWriter`) |
| `entrypoint` | reachable from `main()` / `init()` |
| `public` | reachable from the library's public API |
| `module` | runs at import or class-load time |
| `unreachable` | no path from any entry point: dead code |

This feeds the Phase 3 risk score: handler-reachable RSA matters more than dead code.

### Stage 3: Context classifier (`src/quantascan/classifier/`)

Discovery over-reports: tests, comments and non-security uses all look like crypto. Each code
finding is labelled with one of four labels:

| Label | Meaning | Example |
|---|---|---|
| **TP** (genuine) | real use of the algorithm in production code | `rsa.generate_private_key(...)` in a service |
| **FP-Context** (not real use) | comment, docstring, or a name that only looks like the algorithm | `# RSA is vulnerable`, `rsa.prime.getprime` |
| **FP-Safe** (non-security use) | algorithm used, but not for security | `hashlib.md5(url)` as a cache key |
| **FP-Test** (test code) | inside tests | `tests/test_keys.py` |

It works in three steps, cheapest first:

1. **Test-path rule**: files under `tests/`, `test_*.py`, `*_test.go`, `*Test.java` → FP-Test.
2. **Lexical rule**: a tokenizer decides whether the flagged line is only a comment or
   docstring → FP-Context.
3. **Local LLM** for everything else: **qwen3:8b** via Ollama, at temperature 0 with
   JSON-schema output. The prompt holds the numbered code window, the enclosing function, a
   lexical hint, and the **4 most similar labelled examples** retrieved from
   `data/fewshot/dev_examples_v1.jsonl`. The model answers with a label and a one-sentence
   reason. For example: *"The MD5 hash is used to generate a cache key, not for security
   purposes."*

Config, certificate and dependency findings skip the classifier: they are facts about the
deployment.

### Stage 4: NIST guidance (`src/quantascan/classifier/knowledge.py`)

The NIST PDFs (FIPS 203/204/205 and IR 8547) are split into 513 chunks and embedded with
**nomic-embed-text** into a local **ChromaDB** index. Each finding's replacement
(e.g. "ML-KEM-768 or hybrid X25519MLKEM768") comes with the NIST pages that support it,
e.g. *"NIST IR 8547 ipd, p.23"*.

### Output

A JSON report (`quantascan scan ... -o report.json`), a table in the terminal, and the
**dashboard**.

## 5. The dashboard

`uv run quantascan dashboard` opens a dark-themed Streamlit app on http://localhost:8501 with
three pages:

- **Scan**: pick a project, toggle each stage, and watch the pipeline run. Then explore the
  results: overview charts, a filterable findings table (select a row to see the verdict and
  its reason, exposure, replacement with NIST citations, and the highlighted code), and a
  migration plan grouped by replacement. **Load last** reopens the previous scan instantly.
- **Benchmarks**: our results vs the published baseline, every configuration, and a confusion
  matrix.
- **How it works**: the pipeline, and a live check that every tool and model is available.

`demo/payments-service/` is a small, fictional, intentionally insecure service in Python, Java
and Go, with configs, a certificate and dependency files. It exists for demos. Scanning it
gives 26 findings:
- RSA, ECDSA and ECDH reachable from web handlers,
- 3DES and DES in dead code,
- an MD5 cache key, labelled non-security use,
- a test key, labelled test code.

## 6. Datasets

| Dataset | What it is | Used for |
|---|---|---|
| **quantum-safe-auditor** (arXiv 2604.00560, MIT) | 602 hand-labelled findings from the paper's own regex scanner, plus 49 extra bc-java rows = **651 rows** across python-ecdsa, python-rsa, python-jose, bc-java, node-jsonwebtoken | the main classifier benchmark |
| **shorbreak** (Apache-2.0) | 74 in-scope labelled locations across code, configs, certificates and manifests | detection recall |
| **Our fixtures** (`tests/fixtures/`) | 115 labelled lines covering all 21 classes, including deliberate negatives | regression tests |
| **NIST corpus** | FIPS 203, 204, 205, IR 8547 ipd | retrieval for guidance |

The paper's original repositories (forks) no longer exist. We check out the **upstream**
repositories at the last commit before the paper's cut-off (31 March 2026) and relocate every
labelled row by its code snippet; all 651 were found. The rows are split, stratified by
label × repository, into:

- **Dev, 170 rows**: used to design the prompt; these are also the few-shot examples.
- **Test, 481 rows**: held out and reported once; never used for tuning.

## 7. Results

### Phase 2: classifier on the held-out test split (481 rows)

The baseline keeps every candidate its regex scanner raises, so its recall is 1.0 by
construction. We filter **the same candidates**, so precision is directly comparable.

| Configuration | Precision | Recall | F1 | 4-class macro-F1 |
|---|---|---|---|---|
| Baseline (regex, keeps everything) | 0.495 | 1.000 | 0.662 | — |
| Rules only (test path + comment/docstring) | 0.940 | 0.983 | 0.961 | 0.720 |
| **Default: rules → qwen3:8b + 4 retrieved examples** | **0.954** | **0.954** | **0.954** | **0.819** |
| Rules → qwen3:8b, zero-shot | 0.956 | 0.908 | 0.931 | 0.759 |
| Rules → qwen3:8b + examples + NIST passages | 0.961 | 0.937 | 0.949 | 0.807 |
| Rules → qwen2.5-coder:7b + 4 examples | 0.966 | 0.840 | 0.899 | 0.751 |
| qwen3:8b alone (no rules) | 0.646 | 0.920 | 0.759 | 0.566 |

How to read this:

- **The default meets both O2 targets** on data it never saw: precision 0.954 (95% CI
  0.926–0.979) and recall 0.954.
- **Retrieved examples matter.** Zero-shot, the model treated many import lines as "not real
  use"; four similar labelled examples teach it the annotators' conventions, lifting recall
  from 0.908 to 0.954.
- **Rules do the heavy lifting on this benchmark**: they settle tests and comments
  deterministically. The LLM's added value is the four-way judgement, especially recognising
  non-security use, which rules cannot do. That is why macro-F1 rises from 0.720 to 0.819.
- **The LLM alone is not enough**: without the rules, precision falls to 0.646.
- **NIST passages in the classifier prompt don't help**, and they make it slower. NIST
  retrieval is used for guidance instead.
- Some remaining errors are **label noise**: the same docstring line is labelled TP in the
  test split and FP-Context in dev.
- `qwen3:8b alone` had 34 malformed answers (confidence "100" instead of "1.0") that were kept
  as genuine; the parser now accepts both.

Each classified finding takes about 3 s on an RTX 4060 laptop GPU.

### Phase 1: detection

- **Own fixtures**: 115/115 labelled lines found, no false positives.
- **shorbreak**: recall 1.000, precision 1.000 on 74 in-scope labels. Caveat: two bugs were
  fixed while scoring against it.
- **Baseline's comment/docstring false positives**: QuantaScan flags only 0.9% of them,
  because the rules work on the syntax tree.

Details: [docs/phase1_results.md](phase1_results.md). Raw numbers live in `eval/results/`.

### How we verified it

- **86 automated tests** (`uv run pytest`): rules, lexer, call graph, CodeQL end-to-end in all
  three languages, certificate parsing, fixtures.
- **Like-for-like comparison**: the classifier filters exactly the baseline's own candidates.
- **No test-set tuning**: prompts were designed on dev only, and test is reported once.
- **Reproducible**: temperature 0, fixed seed, pinned upstream commits, and cached predictions
  in `eval/results/classifier/`.

## 8. Repository map

```
src/quantascan/
  cli.py              `quantascan` command: scan, dashboard, doctor, index-nist, version
  config.py           settings (env-overridable); tool paths; CodeQL workaround
  taxonomy.py         the 21 vulnerability classes, severity, NIST replacement
  models.py           Finding / ScanReport schema (pydantic)
  discovery/          Semgrep runner, config / certificate / dependency scanners
  classifier/         context.py (code window), lexical.py (comment/docstring),
                      llm.py (classifier + prompt), knowledge.py (Chroma stores),
                      pipeline.py (apply to a report)
  reachability/       codeql.py (build DBs, run queries, BFS exposure)
  dashboard/app.py    Streamlit app
  risk/, cbom/        Phase 3 placeholders
rules/semgrep/        54 Semgrep rules (python/, java/, go/)
queries/codeql/       functions.ql + calls.ql per language
data/fewshot/         170 labelled dev examples (committed)
demo/payments-service fictional demo target
eval/                 dataset builder, evaluation scripts, results/
tests/                pytest suite + fixtures
docs/                 this overview, Phase 1 results, demo run-sheet, Review I deck
scripts/              fetch_external.py: benchmarks + NIST PDFs
```

## 9. Running it yourself

### Prerequisites

| Tool | Why | Install |
|---|---|---|
| [uv](https://docs.astral.sh/uv/) | Python 3.12 environment | `winget install astral-sh.uv` |
| Semgrep | code scanning | `uv tool install semgrep` |
| [Ollama](https://ollama.com) | local models | then `ollama pull qwen3:8b`, `ollama pull nomic-embed-text` (optional: `qwen2.5-coder:7b`) |
| CodeQL CLI bundle | reachability (optional) | download the bundle from github/codeql-action releases; put `codeql` on PATH |
| Java 17 and Go | CodeQL extraction for Java / Go (optional) | any recent JDK; Go ≥ 1.21 |

A GPU with ~8 GB VRAM runs the models comfortably; a CPU works, just slowly.

### First-time setup

```powershell
git clone https://github.com/Saber0722/quantascan.git
cd quantascan
uv sync
uv tool install semgrep
uv run python scripts/fetch_external.py   # benchmarks + NIST PDFs
uv run quantascan index-nist              # embed the NIST PDFs (≈40 s)
uv run quantascan doctor                  # checks every tool and model
uv run pytest                             # 86 tests
```

### Everyday use

```powershell
# full pipeline on the demo project
uv run quantascan scan demo/payments-service --classify --reach --guidance -o out/report.json

# the dashboard
uv run quantascan dashboard
```

Useful flags: `--drop-fp` keeps only genuine findings, `--exclude-tests` drops test paths,
`--no-semgrep` skips code scanning, `--model qwen2.5-coder:7b` switches models. If CodeQL or Go
were installed after your terminal opened, set
`$env:QS_EXTRA_PATH = "<codeql folder>;<go\bin folder>"` first.

### Reproducing the evaluation

```powershell
uv run python eval/shorbreak_eval.py                 # Phase 1 detection
uv run python eval/build_classifier_dataset.py       # clones upstream repos, builds 651 rows
uv run python eval/classifier_eval.py --list         # available configurations
uv run python eval/classifier_eval.py --split test --config rules --config hybrid-qwen3-fs4
```

Predictions are cached per configuration, so rerunning only scores what is missing.

## 10. What's next (Phase 3)

1. **Mosca risk score (O3)**: Mosca's inequality says data is at risk when *x + y > z*: how long
   the data must stay secret (x), plus how long migration takes (y), exceeds the years until a
   quantum computer (z). Combine it with call-graph exposure, then validate the rankings on ≥5
   open-source fintech repositories with Spearman rank correlation.
2. **CBOM and migration report (O4)**: a CycloneDX 1.6 cryptographic bill of materials and a
   per-repository migration plan.
3. **CI integration**: a GitHub Action and Docker image that flag new high-risk crypto in pull
   requests.
4. **Classifier hardening**: more non-security examples, re-auditing inconsistent benchmark
   labels, and testing on real fintech code.
5. **Wider coverage**: JavaScript/TypeScript and C/C++, and checking suggested replacements
   with liboqs.

## 11. Glossary

| Term | Meaning |
|---|---|
| **Shor's algorithm** | quantum algorithm that breaks RSA, ECC and DH |
| **Grover's algorithm** | quantum search; halves symmetric key strength (why AES-128 is flagged) |
| **PQC** | post-quantum cryptography: algorithms believed secure against quantum computers |
| **ML-KEM / ML-DSA / SLH-DSA** | NIST's PQC standards (FIPS 203 / 204 / 205) |
| **Hybrid (e.g. X25519MLKEM768)** | classical + post-quantum key exchange together, for the transition period |
| **CBOM** | Cryptographic Bill of Materials: an inventory of crypto assets (CycloneDX format) |
| **Mosca's inequality** | *x + y > z*: the rule of thumb for when data is at quantum risk |
| **TP / FP** | true positive (real finding) / false positive (not a real finding) |
| **Precision / recall / F1** | share of kept findings that are real / share of real findings kept / their harmonic mean |
| **Macro-F1** | F1 averaged over the four labels equally, so rare labels count |
| **RAG** | retrieval-augmented generation: giving the model retrieved text (here, similar examples) |
| **Few-shot** | showing the model a handful of labelled examples in the prompt |
| **Semgrep / CodeQL** | static-analysis tools: syntax-tree pattern matching / queryable code database |
| **Ollama** | runs open-weight LLMs locally |
