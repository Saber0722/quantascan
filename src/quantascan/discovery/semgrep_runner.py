"""Run the QuantaScan Semgrep rules and convert results into Findings."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from quantascan.config import settings
from quantascan.discovery import resolvers
from quantascan.discovery.fs import SKIP_DIRS, is_test_path, rel
from quantascan.discovery.resolvers import Hit, normalize_curve
from quantascan.models import Finding
from quantascan.taxonomy import VulnClass


class SemgrepError(RuntimeError):
    pass


def _parse_message(msg: str) -> dict[str, str]:
    """'api=Cipher|alg=RSA/ECB/PKCS1Padding|size=$SIZE' -> {'api': 'Cipher', 'alg': ...}.

    Unbound metavariables are left as '$NAME' by Semgrep and are dropped here.
    """
    out: dict[str, str] = {}
    for part in msg.split("|"):
        if "=" in part:
            k, v = part.split("=", 1)
            v = v.strip()
            if v and not v.startswith("$"):
                out[k.strip()] = v
    return out


def _int(v: str | None) -> int | None:
    if not v:
        return None
    try:
        return int(v.replace("_", ""))
    except ValueError:
        return None


def _hits_for(meta: dict, vals: dict[str, str]) -> list[Hit]:
    resolver = meta.get("qs_resolver")
    if resolver:
        fn = resolvers.RESOLVERS[resolver]
        if resolver == "jca":
            return fn(vals.get("api", ""), vals.get("alg", ""))
        return fn(vals.get("alg", ""))
    return [Hit(VulnClass(meta["qs_class"]), meta["qs_primitive"])]


def results_to_findings(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        vals = _parse_message(extra.get("message", ""))
        path = Path(r["path"])
        relpath = rel(path if path.is_absolute() else Path.cwd() / path, root)
        snippet = (extra.get("lines") or "").strip()
        for hit in _hits_for(meta, vals):
            curve = hit.curve or normalize_curve(vals.get("curve"))
            f_extra = {}
            if hit.note:
                f_extra["note"] = hit.note
            if vals.get("alg"):
                f_extra["algorithm_id"] = vals["alg"].strip("\"'")
            findings.append(
                Finding(
                    vuln_class=hit.vuln_class,
                    primitive=hit.primitive,
                    file=relpath,
                    line=r["start"]["line"],
                    end_line=r["end"]["line"],
                    source="semgrep",
                    rule_id=r["check_id"].rsplit(".", 1)[-1],
                    language=path.suffix.lstrip(".") or None,
                    snippet=snippet[:400],
                    library=meta.get("qs_library"),
                    key_size=_int(vals.get("size")),
                    curve=curve,
                    is_test_path=is_test_path(relpath),
                    extra=f_extra,
                )
            )
    return findings


def run_semgrep(
    target: Path, rules_dir: Path | None = None, jobs: int | None = None, timeout: int = 1800
) -> tuple[list[Finding], list[str]]:
    """Scan `target` with all QuantaScan rules. Returns (findings, error messages)."""
    binary = shutil.which(settings.semgrep_bin)
    if not binary:
        raise SemgrepError("semgrep not found on PATH (install with `uv tool install semgrep`)")
    rules_dir = rules_dir or settings.rules_dir
    cmd = [
        binary,
        "scan",
        "--config",
        str(rules_dir),
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--quiet",
        "--x-ignore-semgrepignore-files",
        "--no-git-ignore",
        "--max-target-bytes",
        "2000000",
        "--timeout",
        "30",
        "--include",
        "*.py",
        "--include",
        "*.java",
        "--include",
        "*.go",
    ]
    for d in sorted(SKIP_DIRS):
        cmd += ["--exclude", d]
    if jobs:
        cmd += ["--jobs", str(jobs)]
    cmd.append(str(target))
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    if not proc.stdout.strip():
        raise SemgrepError(
            f"semgrep produced no output (exit {proc.returncode}): {proc.stderr[-800:]}"
        )
    data = json.loads(proc.stdout)
    errors = [
        f"semgrep: {e.get('type', 'error')}: {e.get('path', '')} {str(e.get('message', ''))[:160]}"
        for e in data.get("errors", [])
    ]
    return results_to_findings(data, target), errors
