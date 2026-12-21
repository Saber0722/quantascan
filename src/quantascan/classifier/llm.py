"""Context classifier: decides whether a candidate crypto finding is real, using local LLMs only.

Pipeline (each stage can be switched off for ablations):

1. Test-path rule       candidate in test code                      -> FP-Test
2. Lexical rule         flagged line is only a comment / docstring  -> FP-Context
3. Local LLM (Ollama)   everything else: real crypto use, non-security use, or a name that
                        merely looks like an algorithm. Optional prompt additions:
                          * lexical role hint for the line
                          * k nearest labelled dev examples (retrieval-augmented few-shot)
                          * NIST passages about the algorithm (RAG over FIPS 203/204/205, IR 8547)

Output is a Verdict with one of the benchmark's four labels plus a short rationale.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Literal

import ollama
from pydantic import BaseModel, Field, ValidationError, field_validator

from quantascan.classifier.context import CodeContext
from quantascan.classifier.knowledge import Example, ExampleStore, NistRetriever, Passage
from quantascan.config import settings

Label = Literal["TP", "FP-Context", "FP-Safe", "FP-Test"]
LABELS: tuple[str, ...] = ("TP", "FP-Context", "FP-Safe", "FP-Test")


class LLMAnswer(BaseModel):
    """Schema the model must fill; the checks come first so the label is conditioned on them."""

    reasoning: str = Field(description="One short sentence on what the flagged line does.")
    line_role: Literal["code", "import", "comment", "docstring", "string-literal", "metadata"]
    is_documentation: bool = Field(
        description="True if the flagged text is a comment, docstring, doctest or other prose."
    )
    refers_to_flagged_algorithm: bool = Field(
        description="True if the matched name really denotes the flagged cryptographic algorithm "
        "(not a coincidental name, a post-quantum name, or a different algorithm)."
    )
    non_security_purpose: bool = Field(
        description="True only if the algorithm is used for something other than security, "
        "such as a package name, cache key or file checksum."
    )
    label: Label
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("confidence", mode="before")
    @classmethod
    def _percent_to_unit(cls, v: object) -> object:
        """Models sometimes answer 95 or 100 meaning a percentage."""
        if isinstance(v, (int, float)) and 1 < v <= 100:
            return v / 100
        return v


@dataclass
class Verdict:
    label: str
    confidence: float
    rationale: str
    stage: str  # test-path | lexical | llm | llm-error
    model: str | None = None
    latency_s: float = 0.0
    evidence: list[str] = field(default_factory=list)  # NIST citations used in the prompt

    @property
    def keep(self) -> bool:
        return self.label == "TP"


SYSTEM = """You review candidate findings from a scanner that hunts for quantum-vulnerable and \
weak cryptography: RSA, ECC/ECDSA/ECDH, EdDSA/Ed25519/Ed448, X25519/X448, DH, DSA, and weak \
SHA-1/MD5/DES/3DES/RC4/AES-128. Decide whether each candidate is a genuine occurrence of the \
flagged algorithm in production code. Most candidates in crypto libraries ARE genuine.

Decide in this order and stop at the first rule that applies:
1. FP-Test: the file is a test, test fixture or test helper.
2. FP-Context: the flagged text is documentation, i.e. a comment, docstring, doctest or other prose.
3. FP-Context: the matched name does not really denote the flagged algorithm, e.g. a generic \
prime-number helper that merely lives in a module called `rsa`, a post-quantum name such as \
ML-DSA that merely contains "DSA". Close relatives belong to the same family (Ed448 counts as \
EdDSA/Ed25519, X448 as X25519, any classical elliptic curve as ECC).
4. FP-Safe: the algorithm is used for a purpose that is not security, e.g. a package name in \
build metadata, a cache key, or a file checksum.
5. TP: everything else. Any executable reference to the algorithm counts, even without a direct \
cryptographic call: imports of its module or classes, constants, OIDs, curve or cipher-suite \
tables, algorithm-name strings used as identifiers, type annotations and isinstance checks, \
algorithm-specific exceptions and error messages, key encoding/decoding, and the library's own \
implementation of the algorithm.

Judge the flagged line (marked >>); use the surrounding code only to understand it. Answer with \
JSON matching the schema; keep the reasoning to one sentence."""


FAMILY = {
    "RSA": "RSA (PKCS#1, OAEP, PSS, RSA keys)",
    "RSA-1024": "RSA with a 1024-bit or weaker key",
    "PKCS1v15": "RSA PKCS#1 v1.5",
    "ECDSA": "ECDSA / elliptic-curve cryptography (any classical curve: P-256, secp256k1, "
    "brainpool, ...)",
    "ECDH": "ECDH / elliptic-curve key agreement",
    "Ed25519": "EdDSA (Ed25519, Ed448)",
    "X25519": "X25519 / X448 key agreement",
    "DSA": "DSA (finite-field Digital Signature Algorithm)",
    "DH": "finite-field Diffie-Hellman",
    "SHA-1": "SHA-1",
    "MD5": "MD5",
    "3DES": "DES / Triple-DES",
    "RC4": "RC4",
    "AES-128": "AES with a 128-bit key",
    "HARDCODED_KEY": "hard-coded key material",
}


def family(algorithm: str) -> str:
    return FAMILY.get(algorithm, algorithm)


def _render_examples(examples: list[Example]) -> str:
    parts = []
    for i, ex in enumerate(examples, 1):
        parts.append(f"Example {i} (label: {ex.label})\n{ex.text}")
    return "\n\n".join(parts)


def _render_passages(passages: list[Passage]) -> str:
    return "\n\n".join(f"[{p.cite()}]\n{p.text[:700]}" for p in passages)


def example_text(ctx: CodeContext, algorithm: str, radius: int = 4) -> str:
    """Compact rendering of a candidate used both to index and to query few-shot examples."""
    lines = ctx.window.splitlines()
    mid = next((i for i, ln in enumerate(lines) if ln.startswith(">>")), len(lines) // 2)
    window = "\n".join(lines[max(0, mid - radius) : mid + radius + 1])
    scope = " > ".join(ctx.enclosing) if ctx.enclosing else "(module level)"
    return (
        f"Flagged algorithm: {family(algorithm)}\nFile: {ctx.file}\nEnclosing scope: {scope}\n"
        f"```{ctx.language}\n{window}\n```"
    )


@dataclass
class ClassifierConfig:
    model: str = field(default_factory=lambda: settings.classifier_model)
    test_rule: bool = True
    lexical_rule: bool = True
    use_llm: bool = True
    lexical_hint: bool = True
    # 4 nearest labelled dev examples: best held-out result (P 0.954 / R 0.954 on 481 rows).
    k_examples: int = 4
    k_nist: int = 0
    radius: int = 12
    num_ctx: int = 8192
    seed: int = 7

    def tag(self) -> str:
        parts = [self.model.replace(":", "-") if self.use_llm else "rules"]
        if not self.test_rule:
            parts.append("notest")
        if not self.lexical_rule:
            parts.append("nolex")
        if self.use_llm and self.lexical_hint:
            parts.append("hint")
        if self.use_llm and self.k_examples:
            parts.append(f"fs{self.k_examples}")
        if self.use_llm and self.k_nist:
            parts.append(f"nist{self.k_nist}")
        return "_".join(parts)


class ContextClassifier:
    def __init__(
        self,
        config: ClassifierConfig | None = None,
        examples: ExampleStore | None = None,
        nist: NistRetriever | None = None,
    ) -> None:
        self.cfg = config or ClassifierConfig()
        self.client = ollama.Client(host=settings.ollama_host)
        wants_examples = self.cfg.use_llm and self.cfg.k_examples > 0
        self.examples = examples if wants_examples else None
        if wants_examples and self.examples is None:
            self.examples = ExampleStore()
            self.examples.ensure_loaded()
        wants_nist = self.cfg.use_llm and self.cfg.k_nist > 0
        self.nist = nist if wants_nist else None
        if wants_nist and self.nist is None:
            self.nist = NistRetriever()

    # -- rules ---------------------------------------------------------------------------
    def _rules(self, ctx: CodeContext, role: str) -> Verdict | None:
        if self.cfg.test_rule and ctx.is_test_path:
            return Verdict("FP-Test", 0.95, "file is on a test path", "test-path")
        if self.cfg.lexical_rule and role in ("comment", "docstring"):
            return Verdict("FP-Context", 0.9, f"flagged line is a {role}", "lexical")
        return None

    # -- llm -----------------------------------------------------------------------------
    def build_messages(
        self, ctx: CodeContext, algorithm: str, role: str, exclude: set[str] | None = None
    ) -> tuple[list[dict], list[str]]:
        user = [f"Flagged algorithm: {family(algorithm)}", ctx.render()]
        if self.cfg.lexical_hint:
            user.append(f"Static analysis: the flagged line is lexically a {role} line.")
        evidence: list[str] = []
        if self.examples is not None:
            shots = self.examples.similar(
                example_text(ctx, algorithm), k=self.cfg.k_examples, exclude=exclude
            )
            if shots:
                user.insert(
                    0,
                    "Labelled examples from other projects, for calibration:\n\n"
                    + _render_examples(shots)
                    + "\n\n---\nNow the finding to label:",
                )
        if self.nist is not None:
            passages = self.nist.search(
                f"{family(algorithm)} quantum-vulnerable cryptography transition", k=self.cfg.k_nist
            )
            evidence = [p.cite() for p in passages]
            user.append("Reference (NIST):\n" + _render_passages(passages))
        return (
            [{"role": "system", "content": SYSTEM}, {"role": "user", "content": "\n\n".join(user)}],
            evidence,
        )

    def _ask(self, messages: list[dict]) -> tuple[LLMAnswer, float]:
        kwargs: dict = {}
        if self.cfg.model.startswith("qwen3"):
            kwargs["think"] = False
        t0 = time.perf_counter()
        last: Exception | None = None
        for attempt in range(2):
            resp = self.client.chat(
                model=self.cfg.model,
                messages=messages,
                format=LLMAnswer.model_json_schema(),
                options={
                    "temperature": 0,
                    "seed": self.cfg.seed + attempt,
                    "num_ctx": self.cfg.num_ctx,
                },
                keep_alive="30m",
                **kwargs,
            )
            try:
                return LLMAnswer.model_validate_json(resp.message.content), (
                    time.perf_counter() - t0
                )
            except (ValidationError, json.JSONDecodeError) as exc:
                last = exc
        raise RuntimeError(f"unparseable model output: {last}")

    def classify(
        self,
        ctx: CodeContext,
        algorithm: str,
        role: str,
        exclude_examples: set[str] | None = None,
    ) -> Verdict:
        ruled = self._rules(ctx, role)
        if ruled is not None:
            return ruled
        if not self.cfg.use_llm:
            return Verdict("TP", 0.6, "no rule fired; kept", "rules-default")
        messages, evidence = self.build_messages(ctx, algorithm, role, exclude_examples)
        try:
            ans, dt = self._ask(messages)
        except Exception as exc:  # noqa: BLE001 - keep the finding if the model fails
            return Verdict("TP", 0.0, f"model error: {exc}", "llm-error", self.cfg.model)
        return Verdict(
            label=ans.label,
            confidence=ans.confidence,
            rationale=ans.reasoning,
            stage="llm",
            model=self.cfg.model,
            latency_s=round(dt, 3),
            evidence=evidence,
        )
