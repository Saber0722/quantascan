"""Phase 2 unit tests: lexical roles, code context, rule stages, NIST chunking (no LLM needed)."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantascan.classifier.context import extract
from quantascan.classifier.knowledge import chunk, clean_page
from quantascan.classifier.lexical import line_roles
from quantascan.classifier.llm import ClassifierConfig, ContextClassifier, LLMAnswer, family

PY = '''"""Module docstring mentioning RSA."""
import rsa
from rsa.pkcs1 import (
    sign,
    verify,
)


def make_key():
    """Generate an RSA key.

    >>> rsa.newkeys(512)
    """
    # RSA is quantum-vulnerable
    x = "RSA"
    return rsa.newkeys(2048)  # inline comment
'''

JAVA = """package com.x;

import java.security.KeyPairGenerator;

/**
 * Uses RSA keys.
 */
public class K {
    // RSA here
    String s = "/* not a comment */ RSA";
    void gen() throws Exception {
        KeyPairGenerator.getInstance("RSA"); /* trailing */
    }
}
"""


def test_python_roles():
    r = line_roles(PY, "python")
    assert r[0] == "docstring"
    assert r[1] == "import"
    assert r[2:6] == ["import"] * 4  # parenthesised import continuation
    assert r[9:13] == ["docstring"] * 4  # docstring incl. doctest line
    assert r[13] == "comment"
    assert r[14] == "code"  # string literal assigned is code, not prose
    assert r[15] == "code"  # code with trailing comment


def test_python_fallback_for_py2_source():
    src = 'print "hi"\n# RSA\n"""doc\nRSA\n"""\nimport rsa\n'
    assert line_roles(src, "python") == [
        "code", "comment", "docstring", "docstring", "docstring", "import",
    ]  # fmt: skip


def test_brace_roles():
    r = line_roles(JAVA, "java")
    assert r[0] == "import" and r[2] == "import"
    assert r[4:7] == ["comment"] * 3
    assert r[8] == "comment"
    assert r[9] == "code"  # comment markers inside a string literal
    assert r[11] == "code"


def test_context_enclosing(tmp_path: Path):
    (tmp_path / "m.py").write_text(PY, encoding="utf-8")
    ctx = extract(tmp_path, "m.py", 16, radius=2)
    assert ctx is not None
    assert ctx.enclosing == ["def make_key():"]
    assert ">> 16 |" in ctx.window
    (tmp_path / "K.java").write_text(JAVA, encoding="utf-8")
    jctx = extract(tmp_path, "K.java", 12)
    assert jctx is not None
    assert jctx.enclosing[-1].startswith("void gen()")
    assert jctx.enclosing[0].startswith("public class K")


def test_test_path_detected(tmp_path: Path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_k.py").write_text("import rsa\n", encoding="utf-8")
    ctx = extract(tmp_path, "tests/test_k.py", 1)
    assert ctx is not None and ctx.is_test_path


@pytest.mark.parametrize(
    ("rel", "role", "expected"),
    [
        ("tests/test_k.py", "code", "FP-Test"),
        ("app/k.py", "comment", "FP-Context"),
        ("app/k.py", "docstring", "FP-Context"),
        ("app/k.py", "code", "TP"),  # rules-only default keeps the finding
    ],
)
def test_rule_stages(tmp_path: Path, rel: str, role: str, expected: str):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("import rsa\nrsa.newkeys(2048)\n", encoding="utf-8")
    ctx = extract(tmp_path, rel, 2)
    clf = ContextClassifier(ClassifierConfig(use_llm=False))
    assert clf.classify(ctx, "RSA", role).label == expected


def test_prompt_contains_family_and_hint(tmp_path: Path):
    (tmp_path / "k.py").write_text("from x import Ed448\n", encoding="utf-8")
    ctx = extract(tmp_path, "k.py", 1)
    clf = ContextClassifier(ClassifierConfig(k_examples=0))
    msgs, evidence = clf.build_messages(ctx, "Ed25519", "import")
    user = msgs[1]["content"]
    assert "EdDSA (Ed25519, Ed448)" in user
    assert "lexically a import line" in user
    assert evidence == []
    assert family("UNKNOWN") == "UNKNOWN"


def test_answer_schema_orders_reasoning_first():
    props = list(LLMAnswer.model_json_schema()["properties"])
    assert props[0] == "reasoning" and props.index("label") > props.index("is_documentation")


def test_nist_cleaning_and_chunking():
    page = "NIST IR 8547 ipd (Initial Public Draft)\n136\n137\nRSA and ECDSA will be\ndeprecated after 2030.\n"
    text = clean_page(page)
    assert "136" not in text and "NIST IR 8547 ipd" not in text
    assert "RSA and ECDSA will be deprecated after 2030." in text
    chunks = chunk(" ".join(["word"] * 900), size=1000, overlap=100)
    assert len(chunks) >= 4 and all(len(c) <= 1500 for c in chunks)


def test_default_is_few_shot_and_pool_is_dev_only():
    import json

    from quantascan.classifier.knowledge import FEWSHOT_FILE

    assert ClassifierConfig().k_examples == 4
    rows = [json.loads(x) for x in FEWSHOT_FILE.read_text(encoding="utf-8").splitlines() if x]
    assert len(rows) == 170
    assert {r["label"] for r in rows} <= {"TP", "FP-Context", "FP-Safe", "FP-Test"}
    assert all(r["text"].startswith("Flagged algorithm:") for r in rows)


def test_config_tag():
    assert ClassifierConfig(model="qwen3:8b", k_examples=4).tag() == "qwen3-8b_hint_fs4"
    assert ClassifierConfig(use_llm=False).tag() == "rules"
    assert ClassifierConfig(model="qwen3:8b").tag() == "qwen3-8b_hint_fs4"
