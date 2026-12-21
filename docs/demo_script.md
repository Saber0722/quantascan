# Demo run-sheet (about 8 minutes)

## Before the audience arrives

1. Start Ollama (`OLLAMA_MODELS=F:\Dev\ollama-models`, then `ollama serve`) and make sure no
   evaluation job is using the GPU.
2. Warm the model once, so the first classification does not pay the ~60 s cold load:
   `ollama run qwen3:8b "hi"`.
3. In the project folder:
   ```powershell
   $env:QS_EXTRA_PATH = "F:\Dev\codeql-bundle\codeql;F:\Dev\Go\bin"
   uv run quantascan dashboard
   ```
   Open http://localhost:8501 → **How it works** → check that every component says *found* / *up*.
4. Fallback: a completed scan of the demo project is saved; **Load last** in the sidebar
   restores it instantly if anything misbehaves live.

## Flow

1. **How it works** (1 min): the five stages; everything runs locally, no code leaves the machine.
2. **Scan** → project *Demo: payments-service*, all toggles on → **Run scan** (≈1–2 min).
   Narrate the live status: discovery → CodeQL call graphs for Python, Java and Go →
   classifier → NIST guidance.
3. **Overview**: 26 findings from code, configs, a certificate and dependency manifests.
   Point at *Classifier verdicts*: the MD5 used as a cache key is recognised as *non-security
   use*, the RSA key in `tests/` as *test code*. Point at *Exposure*: most findings are
   reachable from HTTP handlers, the 3DES and DES code has no caller.
4. **Findings** → select the top row (ECDH in the Java ledger handshake): verdict with
   reasoning, *Reachable from a request handler*, replacement ML-KEM-768 with NIST IR 8547
   citations, and the highlighted code. Open *NIST evidence* to show the retrieved passage.
   Then select `app/cache.py:6` to show a filtered finding and its rationale.
5. **Migration plan**: genuine findings grouped by their post-quantum replacement, most
   urgent first.
6. **Benchmarks**: the same candidates the published baseline raised, hand-labelled.
   Baseline precision vs QuantaScan precision and recall; the confusion matrix; Phase 1
   detection results. Mention that prompts were tuned on the dev split only, and the
   held-out test split is reported separately.

## Likely questions

- *Why not just rules?* On this benchmark, rules get most of the binary precision, but they
  cannot recognise non-security use (MD5 cache keys, checksums) or name coincidences; the
  4-class macro-F1 shows the difference.
- *Why a local model?* Source code never leaves the machine, and the results are reproducible
  (temperature 0, fixed seed).
- *What is "Triage"?* A placeholder ordering (severity × exposure). Phase 3 replaces it with
  the Mosca-inequality risk score and adds the CycloneDX CBOM.
