# Phase 1: Discovery engine (O1): results

**Objective O1:** detect at least 15 classes of quantum-vulnerable primitives in Python, Java and
Go, across code, dependencies, configuration files and certificates.

## What was built

| Component | File | Technique |
|---|---|---|
| Code scanner | `rules/semgrep/{python,java,go}/*.yml` + `discovery/semgrep_runner.py` | 54 Semgrep rules (AST-level, import-alias aware, constant propagation) |
| Identifier resolvers | `discovery/resolvers.py` | Map JCA strings, JWT algs, TLS groups/ciphers, SSH names, BouncyCastle classes → class |
| Config scanner | `discovery/configs.py` | Key-aware parsing of nginx/Apache/HAProxy/OpenVPN/IPsec/WireGuard/sshd/YAML/TF/properties |
| Certificate scanner | `discovery/certs.py` | PEM anywhere (incl. indented YAML, `\n`-escaped code strings), DER, OpenSSH keys; PQC certs skipped |
| Dependency scanner | `discovery/deps.py` | requirements, pyproject/Pipfile, pom.xml, Gradle, go.mod (+ Go < 1.24 TLS default) |
| Engine + CLI | `discovery/engine.py`, `cli.py` | `quantascan scan <path> -o report.json` |

### Vulnerability classes (21)

Shor-broken: `rsa-keygen`, `rsa-encryption`, `rsa-signature`, `ec-keygen`, `ecdsa-signature`,
`ecdh-key-agreement`, `eddsa-signature`, `xdh-key-agreement`, `dh-key-agreement`, `dsa-signature`,
`elgamal`, `jwt-classical-alg`, `tls-classical-kex`, `ssh-classical`, `cert-classical-key`,
`private-key-material`.
Grover / classically weak: `aes-128`, `weak-symmetric`, `weak-hash`, `tls-legacy-version`.
Inventory: `crypto-dependency`.

Each class carries its threat model, default severity and NIST PQC replacement (`taxonomy.py`).

## Design decisions

- **AST matching, not regex.** Comments, docstrings, log strings and variable names that merely
  mention an algorithm are never findings.
- **Context-restricted protocol rules.** For example, `tls.CurveP256` is flagged only inside a
  `tls.Config{}`, a `[]tls.CurveID{}` or a `CurvePreferences` assignment, not in a `switch`
  comparison.
- **Negation-aware configs.** `!RC4`, `-TLSv1` and `*disabledAlgorithms*` keys are not findings.
- **PQ-hybrid aware.** `X25519MLKEM768`, ML-KEM/ML-DSA keys and `…-PQ-…` ELB policies are not
  findings. A classical fallback next to a hybrid group is reported, with a note.
- **Tests are scanned, not skipped.** Semgrep skips `tests/` by default; we override that. Each
  finding carries `is_test_path`, and the Phase 2 classifier decides what is test-only code.
- **CodeQL moved to Phase 2.** Its value is dataflow and reachability, which feeds the classifier
  and the exposure term of the risk score. Discovery does not need it.

## Evaluation

### 1. Rule fixtures (`tests/test_fixtures.py`, `tests/test_certs.py`)
Written for this project; independent of the benchmarks below.

- 115 labelled expectations in 14 fixture files, plus 7 generated certificate/key cases.
- **All matched exactly** (no missing, no extra findings), including deliberate negatives:
  docstrings, comments, `usedforsecurity=False`, SHA-256, AES-256, HS256, ML-KEM, ML-DSA,
  disabled-algorithm lists, `switch`/`==` comparisons and placeholder PEMs.
- **21/21 classes exercised.** The full suite has 55 passing tests.

### 2. shorbreak labelled corpus (`eval/shorbreak_eval.py`)
Scored on the 74 quantum-vulnerable or weak labels in supported files. C, C#, JS and npm are
out of scope.

| | Value |
|---|---|
| Recall | **1.000** (74/74) |
| Precision | **1.000** (74/74) |

Caveat: two rule fixes were made while scoring against this corpus: a base64 bug in PEM
decoding, and Go TLS context restriction. It is therefore no longer a held-out test set.

### 3. Baseline sample, arXiv 2604.00560 (`eval/baseline_sample_eval.py`)
594 of the 602 labelled rows are in scope (Python and Java). The original forks are deleted, so
upstream repos are pinned at the last commit before 2026-03-31. All 594 rows were relocated by
snippet. A row counts as flagged if we report within ±2 lines.

| Label | Rows | Flagged by QuantaScan |
|---|---|---|
| FP-Context | 110 | **1 (0.9%)** |
| FP-Safe | 6 | 1 |
| FP-Test | 188 | 24 (12.8%) |
| TP | 290 | 22 (7.6%) |

**Interpretation.** The baseline is a line-regex scanner run *on crypto libraries themselves*
(python-ecdsa, python-rsa, python-jose, bc-java). Its "TP" label means "this line relates to a
vulnerable algorithm", for example:

- `import rsa.pem`
- curve registry entries
- exception classes
- `isinstance` checks
- provider alias tables
- a docstring `:rtype:` line

QuantaScan reports *operations and configuration* that create or use vulnerable crypto. It
covers a library's presence through a single `crypto-dependency` finding, so low "TP" recall on
library internals is a deliberate scope difference.

The precision side is the meaningful comparison for discovery. Of the 116 non-test false
positives the regex baseline produced, AST-based discovery reproduces only 2.

**Implication for Phase 2 (O2).** O2's "≥ 90 % precision while keeping ≥ 95 % recall on a public
labelled benchmark" should be measured as **classifier performance on the baseline's 602
candidates**: given each candidate line and its context, decide TP or FP. This is a like-for-like
comparison with the 71.98 % baseline precision, which excludes test-code false positives. When
test-code false positives are counted, the baseline's precision is about 49.5 %.

## Known limitations / next steps

- Only Python, Java and Go code, per the proposal. JS/TS, C and C# are not scanned.
- Keystores (`.p12`, `.jks`) are not parsed, because they need passwords.
- Reachability (is a finding on a live path?) is deferred to Phase 2 via CodeQL.
- Real-world precision on application repos is not yet measured. That happens in the Phase 3
  validation on 5 or more fintech repos.
