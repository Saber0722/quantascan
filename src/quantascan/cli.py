"""QuantaScan command-line interface."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from quantascan import __version__
from quantascan.config import settings

app = typer.Typer(help="QuantaScan: find and prioritise quantum-vulnerable cryptography.")
console = Console()


@app.command()
def version() -> None:
    """Print the QuantaScan version."""
    console.print(f"quantascan {__version__}")


@app.command()
def scan(
    target: Path = typer.Argument(..., exists=True, help="Directory or file to scan"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write JSON report here"),
    no_semgrep: bool = typer.Option(False, "--no-semgrep", help="Skip code scanning"),
    exclude_tests: bool = typer.Option(False, "--exclude-tests", help="Drop test-path findings"),
    jobs: int | None = typer.Option(None, "--jobs", "-j", help="Semgrep parallel jobs"),
    show: int = typer.Option(25, "--show", help="Max findings to print in the table"),
    classify: bool = typer.Option(
        False, "--classify", help="Run the local-LLM context classifier on code findings"
    ),
    model: str | None = typer.Option(None, "--model", help="Ollama model for --classify"),
    drop_fp: bool = typer.Option(
        False, "--drop-fp", help="With --classify: keep only findings judged TP"
    ),
    reach: bool = typer.Option(False, "--reach", help="CodeQL call-graph exposure per finding"),
    guidance: bool = typer.Option(
        False, "--guidance", help="Cite NIST passages for each finding's replacement"
    ),
) -> None:
    """Discover quantum-vulnerable cryptography in code, configs, certificates and dependencies."""
    from quantascan.discovery.engine import scan as run_scan

    with console.status(f"Scanning {target} ..."):
        report = run_scan(target, use_semgrep=not no_semgrep, jobs=jobs)
    if exclude_tests:
        report.findings = [f for f in report.findings if not f.is_test_path]

    if reach:
        from quantascan.reachability.codeql import annotate, build_callgraph

        with console.status("Building CodeQL call graphs ..."):
            graph, errors = build_callgraph(target)
        annotate(report.findings, graph)
        report.errors += errors

    if classify:
        from quantascan.classifier.llm import ClassifierConfig
        from quantascan.classifier.pipeline import classify_report

        cfg = ClassifierConfig(model=model) if model else ClassifierConfig()
        with console.status("Classifying findings ...") as status:
            classify_report(
                report, cfg, progress=lambda i, n: status.update(f"Classifying {i}/{n} ...")
            )
        if drop_fp:
            report.findings = [
                f for f in report.findings if f.assessment is None or f.assessment.keep
            ]

    if guidance:
        from quantascan.classifier.pipeline import attach_guidance

        with console.status("Retrieving NIST guidance ..."):
            report.errors += attach_guidance(report)

    table = Table(title=f"{len(report.findings)} findings in {report.files_scanned} files")
    cols = ["Severity", "Class", "Primitive", "Location", "Source"]
    if classify:
        cols.append("Verdict")
    if reach:
        cols.append("Exposure")
    for col in cols:
        table.add_column(col)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(report.findings, key=lambda f: (rank[f.severity.value], f.file, f.line))[:show]:
        loc = f"{f.file}:{f.line}" + (" [test]" if f.is_test_path else "")
        row = [f.severity.value, f.vuln_class.value, f.primitive, loc, f.source]
        if classify:
            row.append(f.assessment.label if f.assessment else "-")
        if reach:
            row.append(f.reachability.exposure if f.reachability else "-")
        table.add_row(*row)
    console.print(table)
    console.print({k: v for k, v in report.summary.items() if k != "by_primitive"})
    for err in report.errors[:10]:
        console.print(f"[yellow]warning:[/yellow] {err}")
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"Report written to {output}")


@app.command()
def dashboard(port: int = typer.Option(8501, "--port")) -> None:
    """Open the QuantaScan dashboard (Streamlit, dark theme)."""
    import sys

    from quantascan.config import PROJECT_ROOT

    app_path = Path(__file__).parent / "dashboard" / "app.py"
    cmd = [sys.executable, "-m", "streamlit", "run", str(app_path), "--server.port", str(port)]
    console.print(f"QuantaScan dashboard on http://localhost:{port}  (Ctrl+C to stop)")
    subprocess.run(cmd, cwd=PROJECT_ROOT, check=False)


@app.command("index-nist")
def index_nist(rebuild: bool = typer.Option(False, "--rebuild")) -> None:
    """Build the local retrieval index over NIST FIPS 203/204/205 and IR 8547."""
    from quantascan.classifier.knowledge import build_nist_index

    with console.status("Embedding NIST documents with Ollama ..."):
        n = build_nist_index(rebuild=rebuild)
    console.print(f"NIST index ready: {n} chunks")


@app.command()
def doctor() -> None:
    """Check that external tools and local models are available."""
    table = Table(title="QuantaScan environment")
    table.add_column("Component")
    table.add_column("Status")

    def tool(name: str, binary: str, args: list[str]) -> None:
        path = shutil.which(binary)
        if not path:
            table.add_row(name, "[red]missing[/red]")
            return
        try:
            out = subprocess.run([path, *args], capture_output=True, text=True, timeout=60)
            line = (out.stdout or out.stderr).strip().splitlines()[0]
            table.add_row(name, f"[green]{line}[/green]")
        except Exception as exc:  # noqa: BLE001
            table.add_row(name, f"[yellow]found, but failed: {exc}[/yellow]")

    tool("Semgrep", settings.semgrep_bin, ["--version"])
    tool("CodeQL", settings.codeql_bin, ["version", "--format=terse"])
    tool("Java (CodeQL Java extraction)", "java", ["-version"])
    tool("Go (CodeQL Go extraction)", "go", ["version"])

    try:
        import ollama

        client = ollama.Client(host=settings.ollama_host)
        installed = {m.model for m in client.list().models}
        table.add_row("Ollama server", f"[green]up at {settings.ollama_host}[/green]")
        for model in (settings.classifier_model, settings.compare_model, settings.embed_model):
            hit = any(m == model or m.startswith(model + ":") for m in installed)
            status = "[green]pulled[/green]" if hit else "[red]not pulled[/red]"
            table.add_row(f"  model {model}", status)
    except Exception as exc:  # noqa: BLE001
        table.add_row("Ollama server", f"[red]unreachable: {exc}[/red]")

    console.print(table)


if __name__ == "__main__":
    app()
