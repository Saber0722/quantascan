"""Runtime settings, overridable via environment variables (or a local .env you export)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Extra tool folders (e.g. CodeQL, Go) for shells whose PATH predates their install.
if _extra := os.getenv("QS_EXTRA_PATH"):
    os.environ["PATH"] = _extra + os.pathsep + os.environ.get("PATH", "")


@dataclass(frozen=True)
class Settings:
    ollama_host: str = field(
        default_factory=lambda: os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    )
    # Primary classifier model and a smaller comparison model (both local, fit 8 GB VRAM).
    classifier_model: str = field(
        default_factory=lambda: os.getenv("QS_CLASSIFIER_MODEL", "qwen3:8b")
    )
    compare_model: str = field(
        default_factory=lambda: os.getenv("QS_COMPARE_MODEL", "qwen2.5-coder:7b")
    )
    embed_model: str = field(
        default_factory=lambda: os.getenv("QS_EMBED_MODEL", "nomic-embed-text")
    )
    semgrep_bin: str = field(default_factory=lambda: os.getenv("QS_SEMGREP_BIN", "semgrep"))
    codeql_bin: str = field(default_factory=lambda: os.getenv("QS_CODEQL_BIN", "codeql"))
    rules_dir: Path = PROJECT_ROOT / "rules" / "semgrep"
    data_dir: Path = PROJECT_ROOT / "data"


settings = Settings()


def codeql_env() -> dict[str, str]:
    """Environment for CodeQL subprocesses.

    On this machine the Windows `py` launcher's default points at a removed Python 3.11,
    which makes CodeQL's Python extractor abort. Naming the interpreter explicitly skips
    that `py --version` probe.
    """
    env = dict(os.environ)
    env.setdefault("CODEQL_EXTRACTOR_PYTHON_OPTION_PYTHON_EXECUTABLE_NAME", "python")
    return env
