"""Rich terminal rendering for JotaUndress Phase-1 triage reports."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from jud.models import AnalysisReport, Severity
from jud.ui.theme import RICH_THEME
from jud.utils.io import format_size

SPARK_BARS = "▁▂▃▄▅▆▇█"


def render_entropy_sparkline(values: list[float]) -> str:
    """Convert entropy values (0.0-8.0) into a compact Unicode sparkline."""
    if not values:
        return "(empty)"
    chars: list[str] = []
    for value in values:
        normalized = max(0.0, min(1.0, value / 8.0))
        idx = min(len(SPARK_BARS) - 1, int(normalized * len(SPARK_BARS)))
        chars.append(SPARK_BARS[idx])
    return "".join(chars)


def _severity_label(severity: Severity) -> Text:
    if severity == Severity.CRITICAL:
        return Text("CRIT", style=RICH_THEME["crit"])
    if severity == Severity.WARNING:
        return Text("WARN", style=RICH_THEME["warn"])
    return Text("INFO", style=RICH_THEME["info"])


def print_triage_report(report: AnalysisReport, console: Console) -> None:
    """Render identity summary, entropy profile, findings, and next steps."""
    ident = report.identity
    status_text = (
        f"[{RICH_THEME['crit']}]MISMATCH ({ident.actual_extension or 'no ext'} != {ident.format_name})[/]"
        if ident.is_mismatch
        else f"[{RICH_THEME['ok']}]MATCH[/]"
    )

    summary = Table.grid(padding=(0, 2))
    summary.add_column(style=RICH_THEME["muted"], no_wrap=True)
    summary.add_column(style=RICH_THEME["bone"])
    summary.add_row("File", report.file_name)
    summary.add_row("Size", f"{format_size(report.size_bytes)} ({report.size_bytes:,} bytes)")
    summary.add_row("SHA-256", report.sha256[:24] + "...")
    summary.add_row("Real Type", f"{ident.format_name} ({ident.family.value})  •  {status_text}")
    summary.add_row("Magic Bytes", ident.magic_hex or "(none)")
    summary.add_row(
        "Entropy",
        f"{report.entropy.global_entropy:.2f}/8.00  {render_entropy_sparkline(report.entropy.block_values)}",
    )

    console.print(
        Panel(
            summary,
            title=f"[{RICH_THEME['title']}]† TRIAGE SUMMARY †[/]",
            border_style=RICH_THEME["border_accent"],
            box=box.HEAVY,
            padding=(1, 2),
        )
    )

    findings_table = Table(
        title="Findings",
        title_style=RICH_THEME["title"],
        box=box.SIMPLE_HEAVY,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
        expand=True,
    )
    findings_table.add_column("Level", no_wrap=True, width=6)
    findings_table.add_column("Category", style=RICH_THEME["muted"], no_wrap=True, width=12)
    findings_table.add_column("Title", style=RICH_THEME["bone"])
    findings_table.add_column("Detail", style=RICH_THEME["muted"])

    if report.findings:
        for item in report.findings:
            findings_table.add_row(
                _severity_label(item.severity),
                item.category,
                item.title,
                item.detail,
            )
    else:
        findings_table.add_row(
            Text("OK", style=RICH_THEME["ok"]),
            "base",
            "No header or entropy anomalies detected",
            "Run strings, carving, or format-specific analyzers for deeper inspection.",
        )

    console.print(findings_table)

    actions_table = Table(
        title="Recommended Next Steps",
        title_style=RICH_THEME["title"],
        box=box.SIMPLE,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
        expand=True,
    )
    actions_table.add_column("#", justify="right", style=RICH_THEME["title"], width=4)
    actions_table.add_column("Action", style=RICH_THEME["bone"])
    actions_table.add_column("Why", style=RICH_THEME["muted"])

    for index, action in enumerate(report.actions, start=1):
        actions_table.add_row(f"[{index}]", action.label, action.reason)

    console.print(actions_table)

