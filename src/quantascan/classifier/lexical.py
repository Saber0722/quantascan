"""Deterministic lexical role of a source line: is the flagged text code, or prose around code?

Roles
  comment    only comment text on the line (or inside a block comment)
  docstring  inside a Python docstring / bare string statement (incl. doctest lines)
  import     import / package / require statement
  code       anything else that executes

Python uses the stdlib tokenizer (falls back to a line heuristic for code it cannot tokenize,
e.g. Python 2 sources). Brace languages (Java, Go, JS/TS, C, Kotlin) use a small scanner that
tracks //, /* */ and string literals.
"""

from __future__ import annotations

import io
import re
import tokenize
from functools import lru_cache

ROLES = ("comment", "docstring", "import", "code")

_PY_IMPORT = re.compile(r"^\s*(from\s+[\w.]+\s+import\b|import\s+[\w.])")
_BRACE_IMPORT = re.compile(r"^\s*(import\s|package\s|#include\b|using\s)|\brequire\(")
_PY_PROSE_START = re.compile(r'^\s*(#|""")')


def line_roles(text: str, language: str) -> list[str]:
    """Role of every line (index 0 = line 1)."""
    if language == "python":
        return list(_python_roles(text))
    return list(_brace_roles(text))


def role_of(text: str, language: str, line: int) -> str:
    roles = _cached_roles(text, language)
    return roles[line - 1] if 1 <= line <= len(roles) else "code"


@lru_cache(maxsize=64)
def _cached_roles(text: str, language: str) -> tuple[str, ...]:
    return tuple(line_roles(text, language))


def _python_roles(text: str) -> tuple[str, ...]:
    lines = text.splitlines()
    n = len(lines)
    roles = ["blank" if not ln.strip() else "code" for ln in lines]
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return tuple(_python_fallback(lines))

    has_code = [False] * (n + 2)
    comment_lines: set[int] = set()
    doc_ranges: list[tuple[int, int]] = []
    prev_sig = tokenize.NEWLINE  # type of last significant token
    for i, tok in enumerate(toks):
        tt = tok.type
        if tt == tokenize.COMMENT:
            comment_lines.add(tok.start[0])
            continue
        if tt in (
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENDMARKER,
        ):
            if tt in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
                prev_sig = tt
            continue
        is_string = tt == tokenize.STRING or tt == getattr(tokenize, "FSTRING_START", -1)
        if is_string and prev_sig in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
            # A string that starts a logical line; it is a docstring/bare-string statement if
            # the logical line ends right after it.
            j = i + 1
            while j < len(toks) and toks[j].type in (
                tokenize.STRING,
                tokenize.NL,
                tokenize.COMMENT,
            ):
                j += 1
            if j >= len(toks) or toks[j].type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                doc_ranges.append((tok.start[0], toks[j - 1].end[0]))
                prev_sig = tokenize.OP  # consumed
                continue
        for ln in range(tok.start[0], tok.end[0] + 1):
            has_code[ln] = True
        prev_sig = tt

    for a, b in doc_ranges:
        for ln in range(a, b + 1):
            if not has_code[ln]:
                roles[ln - 1] = "docstring"
    for ln in comment_lines:
        if not has_code[ln] and roles[ln - 1] != "docstring":
            roles[ln - 1] = "comment"
    for idx, ln in enumerate(lines):
        if roles[idx] == "code" and _PY_IMPORT.match(ln):
            roles[idx] = "import"
    # Multi-line `from x import (\n a,\n b)` continuation lines.
    _extend_paren_imports(lines, roles)
    return tuple(r if r != "blank" else "code" for r in roles)


def _extend_paren_imports(lines: list[str], roles: list[str]) -> None:
    i = 0
    while i < len(lines):
        if roles[i] == "import" and "(" in lines[i] and ")" not in lines[i]:
            j = i + 1
            while j < len(lines) and roles[j] in ("code", "blank", "comment"):
                if roles[j] == "code":
                    roles[j] = "import"
                if ")" in lines[j]:
                    break
                j += 1
            i = j
        i += 1


def _python_fallback(lines: list[str]) -> list[str]:
    roles, in_doc, quote = [], False, ""
    for ln in lines:
        s = ln.strip()
        if in_doc:
            roles.append("docstring")
            if quote in s:
                in_doc = False
            continue
        if s.startswith("#"):
            roles.append("comment")
        elif s.startswith(('"""', "'''")):
            quote = s[:3]
            roles.append("docstring")
            in_doc = s.count(quote) == 1
        elif _PY_IMPORT.match(ln):
            roles.append("import")
        else:
            roles.append("code")
    return roles


def _brace_roles(text: str) -> tuple[str, ...]:
    """Single pass tracking block comments and string/char/backtick literals."""
    roles: list[str] = []
    in_block = False
    in_raw = False  # Go/JS backtick strings may span lines
    for raw in text.splitlines():
        code_chars = 0
        comment_chars = 1 if in_block else 0  # a line inside or closing a block comment
        i, n = 0, len(raw)
        while i < n:
            c = raw[i]
            if in_block:
                if raw.startswith("*/", i):
                    in_block = False
                    i += 2
                else:
                    comment_chars += not c.isspace()
                    i += 1
                continue
            if in_raw:
                code_chars += 1
                if c == "`":
                    in_raw = False
                i += 1
                continue
            if raw.startswith("//", i):
                comment_chars += len(raw[i:].strip())
                break
            if raw.startswith("/*", i):
                in_block = True
                comment_chars += 1
                i += 2
                continue
            if c in "\"'":
                j = i + 1
                while j < n and raw[j] != c:
                    j += 2 if raw[j] == "\\" else 1
                code_chars += j - i + 1
                i = j + 1
                continue
            if c == "`":
                in_raw = True
                code_chars += 1
                i += 1
                continue
            code_chars += not c.isspace()
            i += 1
        if code_chars:
            roles.append("import" if _BRACE_IMPORT.search(raw) else "code")
        elif comment_chars:
            roles.append("comment")
        else:
            roles.append("code")
    return tuple(roles)
