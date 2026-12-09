from __future__ import annotations

import asyncio
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from pathlib import Path
from typing import Annotated

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console

from apim_assess.analyzer.ai_narrator import NarrativeError, enrich
from apim_assess.analyzer.engine import analyze
from apim_assess.artifacts import write_model, write_text
from apim_assess.collector.apim_core import collect, progress_callback
from apim_assess.config import AiEnrichment, AssessmentConfig, load_analysis_config, load_config
from apim_assess.models.findings import Narrative, PortfolioAssessment, RuleSettings
from apim_assess.models.snapshot import Profile, Snapshot
from apim_assess.reporting.generator import render

app = typer.Typer(
    no_args_is_help=True,
    help="Read-only APIM assessment. WAF/AI gateway checks, offline explorer and roadmap.",
)
console = Console(highlight=False, markup=False, legacy_windows=False, soft_wrap=True)
_silent: ContextVar[bool] = ContextVar("_silent", default=False)
_banner_shown: ContextVar[bool] = ContextVar("_banner_shown", default=False)

BANNER_LINES = (
    (
        "bold bright_cyan",
        r"    ___    ____  ____ __  ___      ___   _____ _____ ______ _____ _____",
    ),
    ("bold cyan", r"   /   |  / __ \/  _//  |/  /     /   | / ___// ___// ____// ___// ___/"),
    (
        "bold deep_sky_blue1",
        r"  / /| | / /_/ // / / /|_/ /_____/ /| | \__ \ \__ \/ __/   \__ \ \__ \ ",
    ),
    (
        "bold dodger_blue1",
        r" / ___ |/ ____// / / /  / /_____/ ___ |___/ /___/ / /___  ___/ /___/ / ",
    ),
    (
        "bold steel_blue1",
        r"/_/  |_/_/   /___//_/  /_/     /_/  |_/____//____/_____/ /____//____/  ",
    ),
)
PROGRESS_STYLES = {
    "step": "cyan",
    "info": "bold bright_cyan",
    "done": "bold green",
    "warn": "yellow",
}


def _configure_utf8() -> None:
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    encoding = getattr(sys.stdout, "encoding", None) or ""
    if callable(reconfigure) and encoding.lower() != "utf-8":
        with suppress(Exception):
            reconfigure(encoding="utf-8", errors="replace")


def emit(text: str, *, style: str | None = None) -> None:
    if _silent.get():
        return
    _configure_utf8()
    console.print(text, style=style, markup=False, soft_wrap=True)


def show_banner() -> None:
    if _silent.get() or _banner_shown.get():
        return
    _banner_shown.set(True)
    for style, line in BANNER_LINES:
        emit(line, style=style)
    emit("⚡ Azure API Management Well-Architected & MCSB Assessment", style="bold bright_white")
    emit("------------------------------------------------------------------------", style="dim")


@contextmanager
def output_mode(silent: bool) -> Iterator[None]:
    prev_silent = _silent.set(_silent.get() or silent)
    prev_banner = _banner_shown.set(False)
    try:
        yield
    finally:
        _banner_shown.reset(prev_banner)
        _silent.reset(prev_silent)


@app.callback()
def main_callback(
    silent: Annotated[
        bool,
        typer.Option("--silent", "-s", help="Suppress console banner and progress output."),
    ] = False,
) -> None:
    _silent.set(silent)


@app.command("mcp")
def mcp_command(
    workspace: Annotated[Path, typer.Option("--workspace", exists=True, file_okay=False)],
) -> None:
    """Serve local MCP tools over stdio; requires the optional mcp extra."""
    try:
        from apim_assess.mcp.server import create_server
    except ModuleNotFoundError as exc:
        if exc.name not in {"mcp", "psutil"}:
            raise
        Console(stderr=True, markup=False).print(
            'MCP dependencies missing. Install apim-assess with the "mcp" extra.'
        )
        raise typer.Exit(2) from exc
    create_server(workspace).run(transport="stdio")


@contextmanager
def input_errors() -> Iterator[None]:
    try:
        yield
    except ValidationError as exc:
        emit(
            f"❌ Invalid configuration or artifact schema ({exc.error_count()} issue(s)). "
            "Use the example configuration and matching schema-version artifacts.",
            style="bold red",
        )
        raise typer.Exit(2) from exc
    except yaml.YAMLError as exc:
        emit("❌ Invalid YAML configuration. Check YAML syntax.", style="bold red")
        raise typer.Exit(2) from exc
    except OSError as exc:
        emit(
            "❌ Cannot read or write the requested path. Check paths and permissions.",
            style="bold red",
        )
        raise typer.Exit(2) from exc
    except ValueError as exc:
        emit(f"❌ {exc}", style="bold red")
        raise typer.Exit(2) from exc


def distinct_paths(*paths: Path | None) -> None:
    resolved = [str(path.resolve()).casefold() for path in paths if path is not None]
    if len(set(resolved)) != len(resolved):
        raise ValueError("Input and output paths must be different.")


def run_collect(config: AssessmentConfig, output: Path) -> Snapshot:
    show_banner()
    emit("🔭 Stage: Azure Discovery & Collection", style="bold bright_cyan")
    token = progress_callback.set(
        lambda kind, message: emit(f"  {message}", style=PROGRESS_STYLES.get(kind, "cyan"))
    )
    try:
        snapshot = asyncio.run(collect(config))
    finally:
        progress_callback.reset(token)
    write_model(output, snapshot)
    emit(
        f"💾 Saved {output}: {len(snapshot.instances)} instance(s), "
        f"{len(snapshot.collection_warnings)} collection warning(s).",
        style="bold green",
    )
    for warning in snapshot.collection_warnings:
        emit(
            f"⚠️  Warning {warning.module}/{warning.code}: {warning.message}",
            style="yellow",
        )
    if not any(instance.core_status == "available" for instance in snapshot.instances):
        emit(
            "❌ No readable APIM instances; partial snapshot saved. Check targets and access.",
            style="bold red",
        )
        raise typer.Exit(2)
    return snapshot


def _format_summary(assessment: PortfolioAssessment) -> tuple[str, str]:
    passed = sum(
        f.result.outcome == "pass" and f.waiver_justification is None for f in assessment.findings
    )
    failed = sum(
        f.result.outcome == "fail" and f.waiver_justification is None for f in assessment.findings
    )
    unknown = sum(
        f.result.outcome == "unknown" and f.waiver_justification is None
        for f in assessment.findings
    )
    waived = sum(f.waiver_justification is not None for f in assessment.findings)
    not_applicable = sum(
        f.result.outcome == "not_applicable" and f.waiver_justification is None
        for f in assessment.findings
    )
    unsupported = sum(
        f.result.outcome == "unsupported" and f.waiver_justification is None
        for f in assessment.findings
    )
    outcomes = (
        f"📊 Outcomes: ✅ {passed} pass | ❌ {failed} fail | ⚠️  {unknown} unknown | "
        f"🛡️  {waived} waived | ⏭️  {not_applicable} not_applicable | 🚫 {unsupported} unsupported"
    )
    pillar_parts = [
        f"{score.pillar} {f'{score.score:.1f}%' if score.score is not None else 'N/A'}"
        for score in assessment.pillar_scores
    ]
    mcsb_part = (
        f"MCSB {assessment.mcsb_assessed_score:.1f}%"
        if assessment.mcsb_assessed_score is not None
        else "MCSB N/A"
    )
    scores_line = "🏛️  Scores:   " + " | ".join([*pillar_parts, mcsb_part])
    return outcomes, scores_line


def run_analyze(
    snapshot: Snapshot,
    output: Path,
    settings: RuleSettings | None = None,
    ai: AiEnrichment | None = None,
) -> PortfolioAssessment:
    show_banner()
    emit(
        f"🧠 Stage: Evaluating Well-Architected & MCSB rules across "
        f"{len(snapshot.instances)} instance(s)...",
        style="bold magenta",
    )
    assessment = analyze(snapshot, settings)
    if ai is not None:
        emit("  ✨ Generating AI executive narrative...", style="bright_magenta")
        try:
            assessment.narrative = asyncio.run(enrich(assessment, ai))
        except NarrativeError as exc:
            assessment.narrative = Narrative(status="unavailable", error_code=str(exc))
            emit(
                f"⚠️  Warning narrative/{exc}: AI enrichment failed; deterministic findings "
                "are unchanged and saved. Requested enrichment did not complete.",
                style="yellow",
            )
    outcomes, scores_line = _format_summary(assessment)
    emit(f"  {outcomes}", style="bright_white")
    emit(f"  {scores_line}", style="bright_cyan")
    write_model(output, assessment)
    emit(f"💾 Saved {output}: {len(assessment.findings)} rule result(s).", style="bold green")
    return assessment


def run_report(snapshot: Snapshot, assessment: PortfolioAssessment, output: Path) -> None:
    show_banner()
    emit("🎨 Stage: Rendering standalone HTML assessment report...", style="bold bright_blue")
    write_text(output, render(snapshot, assessment))
    emit(f"🚀 Saved {output}.", style="bold green")


@app.command("collect")
def collect_command(
    resource_id: Annotated[list[str] | None, typer.Option("--resource-id")] = None,
    subscriptions: Annotated[list[str] | None, typer.Option("--subscriptions")] = None,
    resource_groups: Annotated[list[str] | None, typer.Option("--resource-groups")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
    env: Annotated[Profile | None, typer.Option("--env")] = None,
    metrics: Annotated[bool | None, typer.Option("--metrics/--no-metrics")] = None,
    lookback_days: Annotated[int | None, typer.Option("--lookback-days", min=1, max=90)] = None,
    output: Annotated[Path, typer.Option("--output")] = Path("output/snapshot.json"),
    silent: Annotated[
        bool,
        typer.Option("--silent", "-s", help="Suppress console banner and progress output."),
    ] = False,
) -> None:
    """Collect sanitized APIM and enabled adjacent signals from explicit Azure targets."""
    with output_mode(silent), input_errors():
        distinct_paths(config, output)
        settings = load_config(
            config,
            resource_id or [],
            subscriptions or [],
            resource_groups or [],
            env,
            metrics,
            lookback_days,
        )
        run_collect(settings, output)


@app.command("analyze")
def analyze_command(
    snapshot: Annotated[Path, typer.Option("--snapshot")],
    output: Annotated[Path, typer.Option("--output")] = Path("output/findings.json"),
    config: Annotated[Path | None, typer.Option("--config")] = None,
    enrich_ai: Annotated[bool, typer.Option("--enrich-ai")] = False,
    silent: Annotated[
        bool,
        typer.Option("--silent", "-s", help="Suppress console banner and progress output."),
    ] = False,
) -> None:
    """Analyze offline; --enrich-ai explicitly opts into aggregate-only remote commentary."""
    with output_mode(silent), input_errors():
        distinct_paths(snapshot, output, config)
        settings = load_analysis_config(config)
        if enrich_ai and settings.ai_enrichment is None:
            raise ValueError("--enrich-ai requires configured ai_enrichment settings.")
        assessment = run_analyze(
            Snapshot.model_validate_json(snapshot.read_text(encoding="utf-8")),
            output,
            settings.rules,
            settings.ai_enrichment if enrich_ai else None,
        )
        if assessment.narrative and assessment.narrative.status == "unavailable":
            raise typer.Exit(2)


@app.command("report")
def report_command(
    snapshot: Annotated[Path, typer.Option("--snapshot")],
    findings: Annotated[Path, typer.Option("--findings")],
    output: Annotated[Path, typer.Option("--output")] = Path("output/apim-assessment-report.html"),
    silent: Annotated[
        bool,
        typer.Option("--silent", "-s", help="Suppress console banner and progress output."),
    ] = False,
) -> None:
    """Render matching saved artifacts to self-contained HTML offline."""
    with output_mode(silent), input_errors():
        distinct_paths(snapshot, findings, output)
        run_report(
            Snapshot.model_validate_json(snapshot.read_text(encoding="utf-8")),
            PortfolioAssessment.model_validate_json(findings.read_text(encoding="utf-8")),
            output,
        )


@app.command("assess")
def assess_command(
    resource_id: Annotated[list[str] | None, typer.Option("--resource-id")] = None,
    subscriptions: Annotated[list[str] | None, typer.Option("--subscriptions")] = None,
    resource_groups: Annotated[list[str] | None, typer.Option("--resource-groups")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
    env: Annotated[Profile | None, typer.Option("--env")] = None,
    metrics: Annotated[bool | None, typer.Option("--metrics/--no-metrics")] = None,
    lookback_days: Annotated[int | None, typer.Option("--lookback-days", min=1, max=90)] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir")] = Path("output"),
    enrich_ai: Annotated[bool, typer.Option("--enrich-ai")] = False,
    silent: Annotated[
        bool,
        typer.Option("--silent", "-s", help="Suppress console banner and progress output."),
    ] = False,
) -> None:
    """Compose the same collect -> analyze -> report stages."""
    with output_mode(silent), input_errors():
        snapshot_path = output_dir / "snapshot.json"
        findings_path = output_dir / "findings.json"
        report_path = output_dir / "apim-assessment-report.html"
        distinct_paths(config, snapshot_path, findings_path, report_path)
        settings = load_config(
            config,
            resource_id or [],
            subscriptions or [],
            resource_groups or [],
            env,
            metrics,
            lookback_days,
        )
        if enrich_ai and settings.ai_enrichment is None:
            raise ValueError("--enrich-ai requires configured ai_enrichment settings.")
        snapshot = run_collect(settings, snapshot_path)
        assessment = run_analyze(
            snapshot,
            findings_path,
            settings.rules,
            settings.ai_enrichment if enrich_ai else None,
        )
        run_report(snapshot, assessment, report_path)
        if assessment.narrative and assessment.narrative.status == "unavailable":
            raise typer.Exit(2)
