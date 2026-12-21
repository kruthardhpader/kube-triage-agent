import json
from pathlib import Path
from typing import Annotated

import typer
from kubernetes.client.exceptions import ApiException
from kubernetes.config.config_exception import ConfigException
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from kube_triage_agent.collector import (
    collect_pod_bundle,
    list_failing_pods,
    load_bundle_from_file,
)
from kube_triage_agent.llm import triage_bundle
from kube_triage_agent.models import IncidentBundle, TriageReport

# no_args_is_help=True prints usage instructions automatically when run with no subcommand.
app = typer.Typer(
    name="kube-triage",
    help="Read-only Kubernetes pod failure triage CLI.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


def _confidence_style(confidence: str) -> str:
    """Map confidence levels to consistent Rich terminal colors."""
    return {"high": "bold red", "medium": "bold yellow", "low": "dim"}.get(confidence, "white")


def _run_triage(incident: IncidentBundle, *, use_llm: bool) -> TriageReport:
    """Execute triage and notify stderr if --llm was requested but fell back to rules."""
    report = triage_bundle(incident, use_llm=use_llm)
    if use_llm and not report.llm_used:
        # Write warnings to stderr so --json stdout remains valid for pipes like jq.
        err_console.print(
            f"[yellow]Warning:[/yellow] LLM enrichment unavailable for "
            f"{incident.namespace}/{incident.pod_name}; showing deterministic analysis."
        )
    return report


def _render_report(report: TriageReport) -> None:
    """Render a single TriageReport cleanly with Rich panels and tables."""
    primary = report.primary_hypothesis
    conf_style = _confidence_style(primary.confidence)
    conf_badge = f"[{conf_style}]{primary.confidence.upper()}[/{conf_style}]"
    mode = "LLM + Heuristics" if report.llm_used else "Deterministic (offline rules)"

    header = (
        f"[bold]Primary Hypothesis[/bold] ({conf_badge} confidence)\n"
        f"{primary.cause}\n\n"
        f"[dim]Mode: {mode} | Secrets redacted: {report.redactions_applied}[/dim]"
    )
    console.print(
        Panel(
            header,
            title=f"[bold cyan]{report.namespace}/{report.pod_name}[/bold cyan]",
            border_style="cyan",
        )
    )

    if report.detected_signals:
        table = Table(title="Detected Signals", show_lines=False)
        table.add_column("Code", style="bold magenta", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Summary")
        table.add_column("Evidence", style="dim")

        for signal in report.detected_signals:
            sev_color = "red" if signal.severity == "high" else "yellow"
            table.add_row(
                signal.code,
                f"[{sev_color}]{signal.severity}[/{sev_color}]",
                signal.summary,
                signal.evidence,
            )
        console.print(table)

    if primary.suggested_readonly_checks:
        console.print("[bold]Suggested read-only checks:[/bold]")
        for cmd in primary.suggested_readonly_checks:
            console.print(f"  [green]$[/green] {cmd}")

    if report.alternative_hypotheses:
        console.print("[dim]Additional signals observed:[/dim]")
        for alt in report.alternative_hypotheses:
            console.print(f"  - ({alt.confidence}) {alt.cause}")

    console.print()


@app.command()
def pod(
    pod_name: Annotated[str, typer.Argument(help="Name of the pod to triage.")],
    namespace: Annotated[
        str,
        typer.Option("-n", "--namespace", help="Kubernetes namespace."),
    ] = "default",
    context: Annotated[
        str | None,
        typer.Option("--context", help="Optional kubeconfig context name."),
    ] = None,
    use_llm: Annotated[
        bool,
        typer.Option("--llm/--no-llm", help="Enable optional LLM enrichment via env config."),
    ] = False,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Print raw JSON output (safe to pipe into jq)."),
    ] = False,
) -> None:
    """Inspect a single live Kubernetes pod and diagnose its failure mode."""
    try:
        incident = collect_pod_bundle(pod_name, namespace, context=context)
    except (ConfigException, ApiException) as exc:
        err_console.print(f"[bold red]Kubernetes API error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    report = _run_triage(incident, use_llm=use_llm)
    if as_json:
        # Use typer.echo instead of rich.Console so stdout stays pure, unwrapped JSON.
        typer.echo(report.model_dump_json(indent=2))
        return
    _render_report(report)


@app.command()
def scan(
    namespace: Annotated[
        str,
        typer.Option("-n", "--namespace", help="Kubernetes namespace to scan."),
    ] = "default",
    context: Annotated[
        str | None,
        typer.Option("--context", help="Optional kubeconfig context name."),
    ] = None,
    use_llm: Annotated[
        bool,
        typer.Option("--llm/--no-llm", help="Enable optional LLM enrichment via env config."),
    ] = False,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Print raw JSON array output."),
    ] = False,
) -> None:
    """Discover and diagnose all unhealthy pods in a namespace."""
    try:
        failing_pods = list_failing_pods(namespace, context=context)
        reports = [
            _run_triage(collect_pod_bundle(name, namespace, context=context), use_llm=use_llm)
            for name in failing_pods
        ]
    except (ConfigException, ApiException) as exc:
        err_console.print(f"[bold red]Kubernetes API error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    if as_json:
        # Serialize as a single valid JSON array so downstream tools like jq can parse it.
        payload = [report.model_dump() for report in reports]
        typer.echo(json.dumps(payload, indent=2))
        return

    if not reports:
        console.print(
            f"[bold green]No unhealthy pods found in namespace '{namespace}'.[/bold green]"
        )
        return

    console.print(
        f"[bold]Found {len(reports)} unhealthy pod(s) in namespace '{namespace}':[/bold]\n"
    )
    for report in reports:
        _render_report(report)


@app.command()
def bundle(
    bundle_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            help="Path to an offline IncidentBundle JSON file.",
        ),
    ],
    use_llm: Annotated[
        bool,
        typer.Option("--llm/--no-llm", help="Enable optional LLM enrichment via env config."),
    ] = False,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Print raw JSON output."),
    ] = False,
) -> None:
    """Diagnose an offline IncidentBundle JSON file without touching a cluster."""
    incident = load_bundle_from_file(bundle_file)
    report = _run_triage(incident, use_llm=use_llm)
    if as_json:
        typer.echo(report.model_dump_json(indent=2))
        return
    _render_report(report)
