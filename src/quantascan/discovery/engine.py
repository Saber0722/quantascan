"""Discovery engine: one walk over the tree for configs/certs/deps, one Semgrep run for code."""

from __future__ import annotations

from pathlib import Path

from quantascan.discovery import certs, configs, deps
from quantascan.discovery.fs import iter_files, read_text, rel
from quantascan.discovery.semgrep_runner import SemgrepError, run_semgrep
from quantascan.models import Finding, ScanReport


def scan_files(root: Path) -> tuple[list[Finding], int]:
    """Non-Semgrep scanners. Returns (findings, number of files inspected)."""
    findings: list[Finding] = []
    count = 0
    for path in iter_files(root):
        count += 1
        relpath = rel(path, root)
        suffix = path.suffix.lower()
        if suffix in certs.DER_EXT:
            text = read_text(path)
            if text is None:
                findings += certs.scan_der(path, relpath)
                continue
        else:
            text = read_text(path)
        if text is None:
            continue
        if "-----BEGIN" in text:
            findings += certs.scan_pem_blocks(relpath, text)
        if certs.is_ssh_pub_candidate(path):
            findings += certs.scan_ssh_public_keys(relpath, text)
        manifest = deps.scan_manifest(path, relpath, text)
        if manifest is not None:
            findings += manifest
            if path.name.lower() != "pyproject.toml":
                continue
        if configs.is_config_file(path):
            findings += configs.scan_config(path, relpath, text)
    return findings, count


def scan(target: Path, *, use_semgrep: bool = True, jobs: int | None = None) -> ScanReport:
    target = target.resolve()
    report = ScanReport(target=str(target))
    findings, count = scan_files(target)
    report.files_scanned = count
    if use_semgrep:
        try:
            code_findings, errors = run_semgrep(target, jobs=jobs)
            findings += code_findings
            report.errors += errors
        except SemgrepError as exc:
            report.errors.append(str(exc))
    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.id, f)
    report.findings = sorted(unique.values(), key=lambda f: (f.file, f.line, f.vuln_class.value))
    return report
