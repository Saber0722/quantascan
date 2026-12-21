"""QuantaScan dashboard (Streamlit, dark theme).

Launch:  uv run quantascan dashboard      (or: uv run streamlit run src/quantascan/dashboard/app.py)

Pages
  Scan         run discovery -> reachability -> context classifier -> NIST guidance on a folder,
               then explore findings, per-finding evidence and the migration plan
  Benchmarks   Phase 1 detection results and Phase 2 classifier results vs the baseline
  How it works pipeline overview and environment check
"""

from __future__ import annotations

import html
import json
import shutil
import time
from collections import Counter
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from quantascan import __version__
from quantascan.config import PROJECT_ROOT, settings
from quantascan.models import Finding, ScanReport
from quantascan.taxonomy import info

# ---------------------------------------------------------------------------------------------
# Palette (validated dark-mode steps; severity uses the reserved status colours + a text label)
SURFACE = "#191919"
TEXT = "#efefef"
TEXT_2 = "#9c9c9c"
GRID = "#2c2c2c"
BLUE = "#338ced"
SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05"]  # categorical slots 1-4, fixed order
SEV_COLOR = {
    "critical": "#dc3c3d",
    "high": "#f18a59",
    "medium": "#fbb315",
    "low": "#9c9c9c",
    "info": "#6b6b6b",
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
VERDICT_ORDER = ["TP", "FP-Context", "FP-Safe", "FP-Test"]
VERDICT_COLOR = dict(zip(VERDICT_ORDER, SERIES, strict=True))
VERDICT_NAME = {
    "TP": "Genuine",
    "FP-Context": "Not real use",
    "FP-Safe": "Non-security use",
    "FP-Test": "Test code",
}
EXPOSURE_ORDER = ["handler", "entrypoint", "public", "module", "unreachable", "unknown"]
EXPOSURE_NAME = {
    "handler": "Reachable from a request handler",
    "entrypoint": "Reachable from main()",
    "public": "Reachable from public API",
    "module": "Runs at import / load",
    "unreachable": "No path from any entry point",
    "unknown": "Not code (config, cert, dependency)",
}

DEMO_TARGETS = {
    "Demo: payments-service (Python + Java + Go + configs)": PROJECT_ROOT
    / "demo"
    / "payments-service",
    "Phase 1 fixtures (all 21 classes)": PROJECT_ROOT / "tests" / "fixtures",
}
OUT_DIR = PROJECT_ROOT / "out" / "dashboard"
LAST_REPORT = OUT_DIR / "last_report.json"
RESULTS = PROJECT_ROOT / "eval" / "results"

CSS = f"""
<style>
  .block-container {{ padding-top: 2.2rem; max-width: 1400px; }}
  h1, h2, h3 {{ letter-spacing: -0.01em; }}
  .qs-sub {{ color: {TEXT_2}; margin-top: -0.6rem; margin-bottom: 1.2rem; }}
  .qs-card {{ background: #222222; border: 1px solid #2e2e2e; border-radius: 10px;
             padding: 14px 16px; height: 100%; }}
  .qs-card h4 {{ margin: 0 0 6px 0; font-size: 0.80rem; font-weight: 600; color: {TEXT_2};
                text-transform: uppercase; letter-spacing: 0.05em; }}
  .qs-card .big {{ font-size: 1.15rem; font-weight: 600; color: {TEXT}; }}
  .qs-card p {{ margin: 4px 0 0 0; color: {TEXT}; font-size: 0.92rem; }}
  .qs-muted {{ color: {TEXT_2}; font-size: 0.85rem; }}
  .qs-dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%;
             margin-right: 6px; vertical-align: middle; }}
  .qs-code {{ background: #141414; border: 1px solid #2e2e2e; border-radius: 8px;
              font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.82rem;
              padding: 8px 0; overflow-x: auto; }}
  .qs-code .ln {{ white-space: pre; padding: 0 14px; color: #cfcfcf; }}
  .qs-code .ln .no {{ color: #5c5c5c; display: inline-block; width: 3.2em; user-select: none; }}
  .qs-code .hit {{ background: rgba(51,140,237,0.16); border-left: 3px solid {BLUE}; }}
  .qs-flow {{ display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }}
  .qs-step {{ background: #222222; border: 1px solid #2e2e2e;
              border-radius: 10px; padding: 12px 14px; }}
  .qs-step b {{ color: {TEXT}; }}
  .qs-step .n {{ color: {BLUE}; font-weight: 700; margin-right: 6px; }}
  .qs-arrow {{ align-self: center; color: #5c5c5c; font-size: 1.3rem; }}
  .qs-pill {{ display: inline-block; border: 1px solid #3a3a3a; border-radius: 999px;
              padding: 1px 9px; margin: 2px 4px 2px 0; font-size: 0.8rem; color: {TEXT}; }}
</style>
"""


# ---------------------------------------------------------------------------------------------
# Small helpers
def dot(color: str) -> str:
    return f'<span class="qs-dot" style="background:{color}"></span>'


def sev_html(sev: str) -> str:
    return f"{dot(SEV_COLOR.get(sev, TEXT_2))}{html.escape(sev.title())}"


def card(title: str, big: str, body: str = "") -> str:
    return f'<div class="qs-card"><h4>{title}</h4><div class="big">{big}</div>{body}</div>'


def base_layout(fig: go.Figure, height: int = 300) -> go.Figure:
    fig.update_layout(
        height=height,
        margin=dict(l=10, r=20, t=10, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=TEXT, size=13),
        hoverlabel=dict(bgcolor="#2a2a2a", bordercolor="#3a3a3a", font=dict(color=TEXT)),
        showlegend=False,
        bargap=0.35,
    )
    fig.update_xaxes(gridcolor=GRID, zerolinecolor=GRID, tickfont=dict(color=TEXT_2))
    fig.update_yaxes(gridcolor=GRID, zerolinecolor=GRID, tickfont=dict(color=TEXT_2))
    return fig


def hbar(labels: list[str], values: list[int], colors: list[str] | str, height: int) -> go.Figure:
    fig = go.Figure(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker=dict(color=colors, cornerradius=4, line=dict(color=SURFACE, width=2)),
            text=values,
            textposition="outside",
            textfont=dict(color=TEXT),
            hovertemplate="%{y}: %{x}<extra></extra>",
            cliponaxis=False,
        )
    )
    base_layout(fig, height)
    fig.update_yaxes(autorange="reversed", showgrid=False)
    fig.update_xaxes(showgrid=True, showticklabels=False)
    return fig


NA = "—"


def verdict(f: Finding) -> str:
    return f.assessment.label if f.assessment and f.assessment.stage != "discovery" else NA


def exposure(f: Finding) -> str:
    if f.reachability and f.reachability.exposure != "unknown":
        return f.reachability.exposure
    return NA


_SEV_W = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0.5}
_EXP_W = {
    "handler": 1.0,
    "entrypoint": 0.9,
    "public": 0.75,
    "module": 0.75,
    "unreachable": 0.3,
    NA: 0.85,  # configs, certificates, dependencies: deployed by definition
}


def triage(f: Finding) -> float:
    """Preliminary ordering only: severity x exposure, damped for non-genuine verdicts."""
    v = verdict(f)
    damp = 1.0 if v in ("TP", NA) else 0.1
    return round(10 * _SEV_W[f.severity.value] / 4 * _EXP_W.get(exposure(f), 0.8) * damp, 1)


def findings_frame(report: ScanReport) -> pd.DataFrame:
    rows = []
    for i, f in enumerate(report.findings):
        rows.append(
            {
                "#": i,
                "Triage": triage(f),
                "Severity": f.severity.value,
                "Class": f.vuln_class.value,
                "Algorithm": f.primitive + (f" {f.key_size}" if f.key_size else ""),
                "Location": f"{f.file}:{f.line}" if f.line else f.file,
                "Source": f.source,
                "Verdict": verdict(f),
                "Exposure": exposure(f),
                "Test path": f.is_test_path,
            }
        )
    df = pd.DataFrame(rows)
    if not df.empty:
        df["_sev"] = df["Severity"].map(SEV_ORDER.index)
        df = df.sort_values(["Triage", "_sev"], ascending=[False, True]).drop(columns="_sev")
    return df


def read_lines(report: ScanReport, rel: str) -> list[str] | None:
    root = Path(report.target)
    base = root.parent if root.is_file() else root
    try:
        return (base / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def code_html(lines: list[str], line: int, radius: int = 8) -> str:
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    out = []
    for n in range(lo, hi + 1):
        cls = "ln hit" if n == line else "ln"
        out.append(
            f'<div class="{cls}"><span class="no">{n}</span>{html.escape(lines[n - 1])}</div>'
        )
    return f'<div class="qs-code">{"".join(out)}</div>'


# ---------------------------------------------------------------------------------------------
# Cached resources
@st.cache_resource(show_spinner=False)
def nist_retriever():
    from quantascan.classifier.knowledge import NistRetriever

    return NistRetriever()


@st.cache_data(show_spinner=False, ttl=3600)
def nist_passages(query: str, k: int = 3) -> list[dict]:
    try:
        return [
            {"cite": p.cite(), "text": p.text, "score": p.score}
            for p in nist_retriever().search(query, k=k)
        ]
    except Exception as exc:  # noqa: BLE001
        return [{"cite": "unavailable", "text": str(exc), "score": 0.0}]


@st.cache_data(show_spinner=False, ttl=30)
def ollama_models() -> list[str] | None:
    try:
        import ollama

        return sorted(m.model for m in ollama.Client(host=settings.ollama_host).list().models)
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------------------------------
# Scan execution
def run_pipeline(
    target: Path,
    *,
    use_semgrep: bool,
    exclude_tests: bool,
    classify: bool,
    model: str,
    reach: bool,
    guidance: bool,
) -> tuple[ScanReport, dict[str, float]]:
    from quantascan.discovery.engine import scan as run_scan

    timings: dict[str, float] = {}
    with st.status("Running QuantaScan ...", expanded=True) as status:
        t = time.perf_counter()
        st.write("**1 · Discovery**: Semgrep rules, configs, certificates, dependencies")
        report = run_scan(target, use_semgrep=use_semgrep)
        if exclude_tests:
            report.findings = [f for f in report.findings if not f.is_test_path]
        timings["Discovery"] = time.perf_counter() - t
        st.write(f"→ {len(report.findings)} findings in {report.files_scanned} files")

        if reach:
            from quantascan.reachability.codeql import annotate, build_callgraph

            t = time.perf_counter()
            st.write("**2 · Reachability**: CodeQL call graphs (Python / Java / Go)")
            graph, errors = build_callgraph(target)
            annotate(report.findings, graph)
            report.errors += errors
            timings["Reachability"] = time.perf_counter() - t
            langs = ", ".join(sorted(graph.languages)) or "none"
            st.write(f"→ analysed: {langs}")

        if classify:
            from quantascan.classifier.llm import ClassifierConfig
            from quantascan.classifier.pipeline import classify_report

            t = time.perf_counter()
            n_code = sum(1 for f in report.findings if f.source == "semgrep")
            st.write(f"**3 · Context classifier**: {model} via Ollama on {n_code} code findings")
            bar = st.progress(0.0)
            classify_report(
                report,
                ClassifierConfig(model=model),
                progress=lambda i, n: bar.progress(i / n, text=f"{i}/{n}"),
            )
            timings["Classifier"] = time.perf_counter() - t

        if guidance:
            from quantascan.classifier.pipeline import attach_guidance

            t = time.perf_counter()
            st.write("**4 · NIST guidance**: retrieval over FIPS 203/204/205 and IR 8547")
            report.errors += attach_guidance(report)
            timings["Guidance"] = time.perf_counter() - t

        status.update(label=f"Done in {sum(timings.values()):.1f}s", state="complete")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LAST_REPORT.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return report, timings


# ---------------------------------------------------------------------------------------------
# Pages
def page_scan() -> None:
    st.title("QuantaScan")
    st.markdown(
        '<div class="qs-sub">Find quantum-vulnerable cryptography, tell real use from noise, '
        "and see how exposed each finding is.</div>",
        unsafe_allow_html=True,
    )

    models = ollama_models()
    with st.sidebar:
        st.subheader("Scan target")
        choice = st.selectbox("Project", [*DEMO_TARGETS, "Custom path ..."])
        if choice == "Custom path ...":
            target = Path(st.text_input("Folder to scan", value=str(PROJECT_ROOT / "demo")))
        else:
            target = DEMO_TARGETS[choice]
        st.caption(str(target))

        st.subheader("Pipeline")
        use_semgrep = st.toggle("Code scanning (Semgrep)", value=True)
        reach = st.toggle(
            "Reachability (CodeQL)",
            value=shutil.which(settings.codeql_bin) is not None,
            disabled=shutil.which(settings.codeql_bin) is None,
            help="Builds a call graph to rate each code finding's exposure.",
        )
        classify = st.toggle(
            "Context classifier (local LLM)",
            value=models is not None,
            disabled=models is None,
            help="Rules for tests and comments, then a local model via Ollama.",
        )
        options = [m for m in (models or []) if "embed" not in m] or [settings.classifier_model]
        default = (
            options.index(settings.classifier_model) if settings.classifier_model in options else 0
        )
        model = st.selectbox("Model", options, index=default, disabled=not classify)
        guidance = st.toggle("NIST guidance (RAG)", value=models is not None)
        exclude_tests = st.toggle("Drop test-path findings", value=False)
        if models is None:
            st.warning("Ollama is not reachable: classifier and guidance are off.")

        run = st.button("Run scan", type="primary", use_container_width=True)
        st.divider()
        st.subheader("Saved reports")
        c1, c2 = st.columns(2)
        load_last = c1.button(
            "Load last", use_container_width=True, disabled=not LAST_REPORT.exists()
        )
        upload = st.file_uploader("Open a report JSON", type="json", label_visibility="collapsed")

    if run:
        if not target.exists():
            st.error(f"Folder not found: {target}")
            return
        report, timings = run_pipeline(
            target,
            use_semgrep=use_semgrep,
            exclude_tests=exclude_tests,
            classify=classify,
            model=model,
            reach=reach,
            guidance=guidance,
        )
        st.session_state["report"] = report
        st.session_state["timings"] = timings
    elif load_last:
        st.session_state["report"] = ScanReport.model_validate_json(LAST_REPORT.read_text("utf-8"))
        st.session_state["timings"] = {}
    elif upload is not None and st.session_state.get("upload_name") != upload.name:
        st.session_state["report"] = ScanReport.model_validate_json(upload.getvalue())
        st.session_state["upload_name"] = upload.name
        st.session_state["timings"] = {}

    report: ScanReport | None = st.session_state.get("report")
    if report is None:
        st.info("Pick a project in the sidebar and press **Run scan**, or load a saved report.")
        _pipeline_strip()
        return
    _render_report(report, st.session_state.get("timings", {}))


def _pipeline_strip() -> None:
    steps = [
        ("1", "Discovery", "54 Semgrep rules · configs · certificates · dependencies"),
        ("2", "Reachability", "CodeQL call graph → exposure of each code finding"),
        ("3", "Context classifier", "test-path & comment rules → local LLM + 4 retrieved examples"),
        ("4", "NIST guidance", "retrieval over FIPS 203/204/205 and IR 8547"),
        ("5", "Prioritise & CBOM", "Mosca risk score, CycloneDX CBOM (Phase 3)"),
    ]
    parts = []
    for n, title, body in steps:
        parts.append(
            f'<div class="qs-step"><span class="n">{n}</span><b>{title}</b>'
            f'<div class="qs-muted">{body}</div></div>'
        )
    st.markdown(f'<div class="qs-flow">{"".join(parts)}</div>', unsafe_allow_html=True)


def _render_report(report: ScanReport, timings: dict[str, float]) -> None:
    fs = report.findings
    classified = any(f.assessment and f.assessment.stage != "discovery" for f in fs)
    reached = any(f.reachability for f in fs)
    code = [f for f in fs if f.source == "semgrep"]
    genuine = [f for f in code if verdict(f) == "TP"]
    noise = [f for f in code if verdict(f) not in ("TP", NA)]
    exposed = [
        f for f in fs if exposure(f) in ("handler", "entrypoint") and verdict(f) != "FP-Test"
    ]
    shor = [f for f in fs if f.threat.value == "shor"]

    st.markdown(
        f'<div class="qs-muted">Target <b>{html.escape(report.target)}</b> · scanned '
        f"{report.scanned_at} · {report.files_scanned} files · QuantaScan {report.version}"
        + (" · " + " · ".join(f"{k} {v:.1f}s" for k, v in timings.items()) if timings else "")
        + "</div>",
        unsafe_allow_html=True,
    )
    st.write("")
    k = st.columns(5)
    k[0].metric("Findings", len(fs))
    k[1].metric(
        "Shor-vulnerable", len(shor), help="Broken by a quantum computer (RSA, ECC, DH, DSA)"
    )
    k[2].metric(
        "Genuine (code)",
        f"{len(genuine)} / {len(code)}" if classified else "-",
        help="Context classifier verdict TP",
    )
    k[3].metric(
        "Filtered noise",
        len(noise) if classified else "-",
        help="Test code, comments, non-security use",
    )
    k[4].metric(
        "Reachable",
        len(exposed) if reached else "-",
        help="Reachable from a request handler or main()",
    )

    for err in report.errors:
        st.warning(err)

    t_over, t_find, t_plan, t_raw = st.tabs(["Overview", "Findings", "Migration plan", "Raw JSON"])
    with t_over:
        _overview(report, classified, reached)
    with t_find:
        _findings(report)
    with t_plan:
        _migration_plan(report)
    with t_raw:
        st.download_button(
            "Download report JSON",
            report.model_dump_json(indent=2),
            file_name="quantascan_report.json",
            mime="application/json",
        )
        st.json(json.loads(report.model_dump_json()), expanded=1)


def _overview(report: ScanReport, classified: bool, reached: bool) -> None:
    fs = report.findings
    c1, c2 = st.columns([3, 2], gap="large")
    with c1:
        st.markdown("##### Findings by class")
        cnt = Counter(f.vuln_class.value for f in fs).most_common()
        st.plotly_chart(
            hbar([c for c, _ in cnt], [n for _, n in cnt], BLUE, 28 * len(cnt) + 40),
            use_container_width=True,
            config={"displayModeBar": False},
        )
    with c2:
        st.markdown("##### By severity")
        sev = Counter(f.severity.value for f in fs)
        labels = [s for s in SEV_ORDER if sev[s]]
        st.plotly_chart(
            hbar(
                [s.title() for s in labels],
                [sev[s] for s in labels],
                [SEV_COLOR[s] for s in labels],
                40 * len(labels) + 40,
            ),
            use_container_width=True,
            config={"displayModeBar": False},
        )
        st.markdown("##### By source")
        src = Counter(f.source for f in fs).most_common()
        st.plotly_chart(
            hbar([s for s, _ in src], [n for _, n in src], BLUE, 40 * len(src) + 40),
            use_container_width=True,
            config={"displayModeBar": False},
        )

    c3, c4 = st.columns(2, gap="large")
    with c3:
        st.markdown("##### Classifier verdicts (code findings)")
        if classified:
            v = Counter(verdict(f) for f in fs if f.source == "semgrep")
            labels = [x for x in VERDICT_ORDER if v[x]]
            st.plotly_chart(
                hbar(
                    [VERDICT_NAME[x] for x in labels],
                    [v[x] for x in labels],
                    [VERDICT_COLOR[x] for x in labels],
                    40 * len(labels) + 40,
                ),
                use_container_width=True,
                config={"displayModeBar": False},
            )
        else:
            st.caption("Run with the context classifier on to see verdicts.")
    with c4:
        st.markdown("##### Exposure (CodeQL call graph)")
        if reached:
            e = Counter(f.reachability.exposure for f in fs if f.reachability)
            labels = [x for x in EXPOSURE_ORDER if e[x]]
            st.plotly_chart(
                hbar(
                    [EXPOSURE_NAME[x] for x in labels],
                    [e[x] for x in labels],
                    BLUE,
                    40 * len(labels) + 40,
                ),
                use_container_width=True,
                config={"displayModeBar": False},
            )
        else:
            st.caption("Run with reachability on to see exposure.")


def _findings(report: ScanReport) -> None:
    df = findings_frame(report)
    if df.empty:
        st.success("No findings.")
        return
    f1, f2, f3, f4 = st.columns([2, 2, 2, 1.4])
    sev = f1.multiselect(
        "Severity", SEV_ORDER, default=[s for s in SEV_ORDER if s in set(df.Severity)]
    )
    src = f2.multiselect("Source", sorted(df.Source.unique()), default=sorted(df.Source.unique()))
    ver = f3.multiselect(
        "Verdict", sorted(df.Verdict.unique()), default=sorted(df.Verdict.unique())
    )
    only_real = f4.toggle("Genuine only", value=False, help="Hide findings the classifier filtered")
    view = df[df.Severity.isin(sev) & df.Source.isin(src) & df.Verdict.isin(ver)]
    if only_real:
        view = view[view.Verdict.isin(["TP", NA])]

    event = st.dataframe(
        view.drop(columns=["#"]),
        hide_index=True,
        use_container_width=True,
        on_select="rerun",
        selection_mode="single-row",
        height=min(42 + 35 * len(view), 460),
        column_config={
            "Triage": st.column_config.ProgressColumn(
                "Triage",
                min_value=0,
                max_value=10,
                format="%.1f",
                help="Preliminary: severity × exposure, damped when the classifier says not genuine. "
                "Phase 3 replaces this with the Mosca risk score.",
            ),
            "Test path": st.column_config.CheckboxColumn("Test"),
            "Location": st.column_config.TextColumn("Location", width="large"),
            "Class": st.column_config.TextColumn("Class", width="medium"),
        },
    )
    st.caption(f"{len(view)} of {len(df)} findings · select a row to see its evidence")
    rows = event.selection.rows if event and event.selection else []
    if not len(view):
        return
    idx = int(view.iloc[rows[0] if rows else 0]["#"])
    _detail(report, report.findings[idx])


def _detail(report: ScanReport, f: Finding) -> None:
    ci = info(f.vuln_class)
    st.divider()
    loc = f"{f.file}:{f.line}" if f.line else f.file
    st.markdown(
        f"#### {html.escape(ci.title)}  \n"
        f'<span class="qs-muted">{sev_html(f.severity.value)} · {html.escape(f.primitive)}'
        f"{' · ' + str(f.key_size) + '-bit' if f.key_size else ''}"
        f"{' · ' + html.escape(f.curve) if f.curve else ''} · <code>{html.escape(loc)}</code> · "
        f"{f.source} · rule <code>{html.escape(f.rule_id)}</code></span>",
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3, gap="medium")
    a = f.assessment
    if a and a.stage != "discovery":
        stage = {
            "test-path": "rule: test path",
            "lexical": "rule: comment / docstring",
            "llm": f"model: {a.model}",
            "llm-error": "model error (kept)",
            "rules-default": "rules only",
        }.get(a.stage, a.stage)
        c1.markdown(
            card(
                "Classifier verdict",
                f"{dot(VERDICT_COLOR.get(a.label, TEXT_2))}{VERDICT_NAME.get(a.label, a.label)} "
                f'<span class="qs-muted">({a.label}, {a.confidence:.2f})</span>',
                f"<p>{html.escape(a.rationale)}</p><p class='qs-muted'>{stage}</p>",
            ),
            unsafe_allow_html=True,
        )
    else:
        c1.markdown(
            card(
                "Classifier verdict",
                "Not classified",
                "<p class='qs-muted'>Only code findings go through the classifier; configs, "
                "certificates and dependencies are facts about the deployment.</p>",
            ),
            unsafe_allow_html=True,
        )
    r = f.reachability
    if r:
        bits = []
        if r.function:
            bits.append(f"function <code>{html.escape(r.function)}</code>")
        if r.hops_from_handler == 0:
            bits.append("is itself a request handler")
        elif r.hops_from_handler is not None:
            bits.append(f"{r.hops_from_handler} call(s) away from a handler")
        elif r.hops_from_entry == 0:
            bits.append("is itself an entry point")
        elif r.hops_from_entry is not None:
            bits.append(f"{r.hops_from_entry} call(s) away from an entry point")
        if r.callers:
            bits.append(f"{r.callers} caller(s)")
        c2.markdown(
            card("Exposure", EXPOSURE_NAME[r.exposure], f"<p>{' · '.join(bits)}</p>"),
            unsafe_allow_html=True,
        )
    else:
        c2.markdown(
            card("Exposure", EXPOSURE_NAME["unknown"] if f.source != "semgrep" else "Not analysed"),
            unsafe_allow_html=True,
        )
    cites = "".join(
        f'<span class="qs-pill">{html.escape(c)}</span>' for c in (a.guidance if a else [])
    )
    c3.markdown(
        card(
            "Migrate to",
            html.escape(ci.replacement),
            f"<p class='qs-muted'>{html.escape(ci.nist_ref)}</p><p>{cites}</p>",
        ),
        unsafe_allow_html=True,
    )

    st.write("")
    lines = read_lines(report, f.file) if f.line else None
    if lines and 1 <= f.line <= len(lines):
        st.markdown(code_html(lines, f.line), unsafe_allow_html=True)
    elif f.snippet:
        st.code(f.snippet)
    if f.message:
        st.caption(f.message)
    with st.expander("NIST evidence (retrieved passages)"):
        for p in nist_passages(f"{ci.title} quantum-vulnerable transition {ci.replacement}"):
            st.markdown(f"**{p['cite']}** · similarity {p['score']:.2f}")
            st.markdown(f"> {p['text'][:900]}")


def _migration_plan(report: ScanReport) -> None:
    fs = [f for f in report.findings if verdict(f) in ("TP", NA)]
    if not fs:
        st.success("Nothing to migrate.")
        return
    groups: dict[str, list[Finding]] = {}
    for f in fs:
        groups.setdefault(info(f.vuln_class).replacement, []).append(f)
    order = sorted(groups.items(), key=lambda kv: -max(triage(f) for f in kv[1]))
    st.caption(
        "Genuine findings grouped by their NIST post-quantum replacement, most urgent first. "
        "Filtered findings (tests, comments, non-security use) are left out."
    )
    for repl, items in order:
        classes = Counter(f.vuln_class.value for f in items)
        worst = min(items, key=lambda f: SEV_ORDER.index(f.severity.value)).severity.value
        exposed = sum(exposure(f) in ("handler", "entrypoint") for f in items)
        with st.expander(
            f"{repl}  ·  {len(items)} finding(s)  ·  worst: {worst}"
            + (f"  ·  {exposed} reachable from entry points" if exposed else ""),
            expanded=False,
        ):
            ref = info(items[0].vuln_class).nist_ref
            st.markdown(
                " ".join(
                    f'<span class="qs-pill">{html.escape(c)} × {n}</span>'
                    for c, n in classes.items()
                )
                + f'<div class="qs-muted" style="margin-top:6px">{html.escape(ref)}</div>',
                unsafe_allow_html=True,
            )
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Location": f"{f.file}:{f.line}" if f.line else f.file,
                            "Algorithm": f.primitive,
                            "Severity": f.severity.value,
                            "Exposure": exposure(f),
                        }
                        for f in sorted(items, key=triage, reverse=True)
                    ]
                ),
                hide_index=True,
                use_container_width=True,
            )


# ---------------------------------------------------------------------------------------------
DEFAULT_CONFIG = "hybrid-qwen3-fs4"
CONFIG_NAMES = {
    "baseline": "Baseline: regex scanner, keeps everything",
    "rules": "Rules only (test path + comment/docstring)",
    "hybrid-qwen3-fs4": "Default: rules → qwen3:8b + 4 retrieved examples",
    "hybrid-qwen3": "Rules → qwen3:8b (zero-shot)",
    "hybrid-coder": "Rules → qwen2.5-coder:7b (zero-shot)",
    "llm-hint-qwen3": "Test rule → qwen3:8b (+ lexical hint)",
    "llm-only-qwen3": "qwen3:8b alone",
    "llm-only-coder": "qwen2.5-coder:7b alone",
    "hybrid-coder-fs4": "Rules → qwen2.5-coder:7b + 4 examples",
    "hybrid-qwen3-fs4-nist2": "Rules → qwen3:8b + examples + NIST passages",
}


def _load_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def page_benchmarks() -> None:
    st.title("Benchmarks")
    st.markdown(
        '<div class="qs-sub">Public, hand-labelled benchmarks; every number below is computed by '
        "the scripts in <code>eval/</code>.</div>",
        unsafe_allow_html=True,
    )

    st.subheader("Phase 2 · Context classifier vs the published baseline")
    splits = [s for s in ("test", "dev") if (RESULTS / "classifier" / f"summary_{s}.json").exists()]
    if not splits:
        st.info("No classifier results yet: run `uv run python eval/classifier_eval.py`.")
    else:
        split = st.radio(
            "Split",
            splits,
            horizontal=True,
            format_func=lambda s: {"test": "Held-out test (481 rows)", "dev": "Dev (170 rows)"}[s],
        )
        summ = _load_json(RESULTS / "classifier" / f"summary_{split}.json") or {}
        base = summ.get("baseline", {})
        rows = [
            {
                "Configuration": CONFIG_NAMES["baseline"],
                "Precision": base.get("precision_incl_test"),
                "Recall": 1.0,
                "F1": base.get("f1_incl_test"),
                "4-class macro-F1": None,
                "Mean latency (s)": None,
            }
        ]
        order = [n for n in CONFIG_NAMES if n in summ] + [n for n in summ if n not in CONFIG_NAMES]
        for name in order:
            s = summ[name]
            if name == "baseline":
                continue
            m = s["keep_metrics"]
            rows.append(
                {
                    "Configuration": CONFIG_NAMES.get(name, name),
                    "Precision": m["precision"],
                    "Recall": m["recall"],
                    "F1": m["f1"],
                    "4-class macro-F1": s["macro_f1_4class"],
                    "Mean latency (s)": s["latency_mean_s"],
                }
            )
        table = pd.DataFrame(rows)
        num = ["Precision", "Recall", "F1", "4-class macro-F1", "Mean latency (s)"]
        table[num] = table[num].apply(pd.to_numeric, errors="coerce")
        main = summ.get(DEFAULT_CONFIG)
        rules = summ.get("rules")
        k = st.columns(4)
        k[0].metric(
            "Baseline precision",
            f"{base.get('precision_incl_test', 0):.3f}",
            help="Regex scanner keeps every candidate. Paper-style precision (test rows left out): "
            f"{base.get('precision_paper_style_excl_test', 0):.3f}",
        )
        if main:
            m = main["keep_metrics"]
            k[1].metric(
                "QuantaScan precision",
                f"{m['precision']:.3f}",
                delta=f"{m['precision'] - base.get('precision_incl_test', 0):+.3f} vs baseline",
                help="Default pipeline: test-path and comment rules, then qwen3:8b with 4 retrieved labelled examples",
            )
            k[2].metric(
                "QuantaScan recall",
                f"{m['recall']:.3f}",
                help="Baseline recall is 1.0 by construction",
            )
            k[3].metric(
                "4-class macro-F1",
                f"{main['macro_f1_4class']:.3f}",
                delta=f"{main['macro_f1_4class'] - rules['macro_f1_4class']:+.3f} vs rules only"
                if rules
                else None,
                help="Separates genuine / not real use / non-security use / test code. "
                "Rules alone cannot recognise non-security use.",
            )

        fig = go.Figure()
        for i, metric in enumerate(["Precision", "Recall"]):
            fig.add_trace(
                go.Bar(
                    name=metric,
                    y=table["Configuration"],
                    x=table[metric],
                    orientation="h",
                    marker=dict(color=SERIES[i], cornerradius=4, line=dict(color=SURFACE, width=2)),
                    text=[f"{v:.3f}" if pd.notna(v) else "" for v in table[metric]],
                    textposition="outside",
                    textfont=dict(color=TEXT, size=11),
                    cliponaxis=False,
                    hovertemplate=f"%{{y}}<br>{metric}: %{{x:.3f}}<extra></extra>",
                )
            )
        base_layout(fig, 70 + 46 * len(table))
        fig.update_layout(
            showlegend=True,
            legend=dict(orientation="h", y=1.08, x=0, font=dict(color=TEXT)),
            barmode="group",
            bargap=0.3,
            bargroupgap=0.08,
        )
        fig.update_yaxes(autorange="reversed", showgrid=False)
        fig.update_xaxes(range=[0, 1.12], tickformat=".1f")
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
        st.dataframe(
            table,
            hide_index=True,
            use_container_width=True,
            column_config={
                c: st.column_config.NumberColumn(c, format="%.3f")
                for c in ["Precision", "Recall", "F1", "4-class macro-F1"]
            }
            | {
                "Mean latency (s)": st.column_config.NumberColumn("Mean latency (s)", format="%.2f")
            },
        )

        st.markdown("##### Confusion matrix")
        names = [n for n in order if n != "baseline"]
        pick = st.selectbox(
            "Configuration",
            names,
            index=names.index(DEFAULT_CONFIG) if DEFAULT_CONFIG in names else 0,
            format_func=lambda n: CONFIG_NAMES.get(n, n),
        )
        conf = summ[pick]["confusion"]
        z = [[conf.get(f"{g}->{p}", 0) for p in VERDICT_ORDER] for g in VERDICT_ORDER]
        heat = go.Figure(
            go.Heatmap(
                z=z,
                x=[f"pred {v}" for v in VERDICT_ORDER],
                y=[f"gold {v}" for v in VERDICT_ORDER],
                colorscale=[[0, "#1e1e1e"], [0.0001, "#0f4a96"], [1, "#84b9f3"]],
                text=z,
                texttemplate="%{text}",
                textfont=dict(color=TEXT),
                showscale=False,
                xgap=2,
                ygap=2,
                hovertemplate="%{y} → %{x}: %{z}<extra></extra>",
            )
        )
        base_layout(heat, 260)
        heat.update_yaxes(autorange="reversed", showgrid=False)
        heat.update_xaxes(showgrid=False, side="top")
        st.plotly_chart(heat, use_container_width=True, config={"displayModeBar": False})
        st.caption(
            "Dataset: quantum-safe-auditor hand labels (arXiv 2604.00560): the baseline's own "
            "candidates, relocated in the upstream repositories. Prompts were tuned on dev only."
        )

    st.divider()
    st.subheader("Phase 1 · Detection")
    sb = _load_json(RESULTS / "shorbreak_eval.json")
    bl = _load_json(RESULTS / "baseline_sample_eval.json")
    c = st.columns(3)
    c[0].markdown(
        card(
            "Own fixtures",
            "115 / 115 labels",
            "<p class='qs-muted'>21 classes, incl. negatives</p>",
        ),
        unsafe_allow_html=True,
    )
    if sb:
        c[1].markdown(
            card(
                "shorbreak corpus",
                f"Recall {sb['recall']:.3f} · Precision {sb['precision']:.3f}",
                f"<p class='qs-muted'>{sb['labels_in_scope']} in-scope labels (Python/Java/Go, "
                "configs, deps)</p>",
            ),
            unsafe_allow_html=True,
        )
    if bl:
        c[2].markdown(
            card(
                "Baseline's FP-Context rows we flag",
                f"{bl['fp_context_flag_rate'] * 100:.1f}%",
                "<p class='qs-muted'>AST rules skip comments and docstrings by construction</p>",
            ),
            unsafe_allow_html=True,
        )


def page_about() -> None:
    st.title("How it works")
    st.markdown(
        '<div class="qs-sub">Everything runs locally: no code leaves the machine.</div>',
        unsafe_allow_html=True,
    )
    _pipeline_strip()
    st.write("")
    st.subheader("Environment")
    rows = []
    for name, binary in [
        ("Semgrep", settings.semgrep_bin),
        ("CodeQL", settings.codeql_bin),
        ("Go", "go"),
        ("Java", "java"),
    ]:
        rows.append({"Component": name, "Status": "found" if shutil.which(binary) else "missing"})
    models = ollama_models()
    rows.append(
        {
            "Component": f"Ollama ({settings.ollama_host})",
            "Status": "up · " + ", ".join(models) if models is not None else "unreachable",
        }
    )
    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
    st.subheader("What the classifier sees")
    st.markdown(
        "- **Test-path rule**: files under `tests/`, `test_*.py`, `*_test.go`, `*Test.java` → *Test code*\n"
        "- **Lexical rule**: the flagged line is only a comment or docstring → *Not real use*\n"
        "- **Local LLM** (qwen3:8b via Ollama, temperature 0, JSON schema output): the numbered "
        "code window, enclosing function, a lexical hint and the 4 most similar labelled examples "
        "(retrieved with nomic-embed-text) → *Genuine*, *Not real use* or *Non-security use*, "
        "with a one-sentence rationale"
    )


# ---------------------------------------------------------------------------------------------
def main() -> None:
    st.set_page_config(
        page_title="QuantaScan",
        page_icon=":material/shield_lock:",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(CSS, unsafe_allow_html=True)
    nav = st.navigation(
        [
            st.Page(page_scan, title="Scan", icon=":material/radar:", default=True),
            st.Page(
                page_benchmarks,
                title="Benchmarks",
                icon=":material/monitoring:",
                url_path="benchmarks",
            ),
            st.Page(
                page_about,
                title="How it works",
                icon=":material/account_tree:",
                url_path="how-it-works",
            ),
        ]
    )
    with st.sidebar:
        st.caption(f"QuantaScan {__version__} · local models only")
    nav.run()


main()
