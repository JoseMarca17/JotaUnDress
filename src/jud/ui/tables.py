"""Renderizado claro en español con Rich para los resúmenes de JotaUndress."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from jud.models import AnalysisReport, FileFamily, Severity
from jud.ui.theme import RICH_THEME
from jud.utils.io import format_size

SPARK_BARS = "▁▂▃▄▅▆▇█"

FAMILY_LABELS = {
    FileFamily.IMAGE: "Imagen",
    FileFamily.AUDIO: "Audio",
    FileFamily.DOCUMENT: "Documento",
    FileFamily.ARCHIVE: "Comprimido",
    FileFamily.TEXT: "Texto",
    FileFamily.UNKNOWN: "Desconocido / Binario",
}

CATEGORY_LABELS = {
    "identity": "Identidad",
    "polyglot": "Políglota",
    "entropy": "Entropía",
    "png": "PNG",
    "jpeg": "JPEG",
    "bmp": "BMP",
    "gif": "GIF",
    "wav": "Audio WAV",
    "zip": "ZIP",
    "pdf": "PDF",
    "office": "Office",
    "tail": "Cola oculta",
    "carve": "Embebido",
    "string": "Texto",
    "text-stego": "Texto oculto",
    "base": "General",
}


def render_entropy_sparkline(values: list[float]) -> str:
    """Convierte valores de entropía (0.0-8.0) en una gráfica Unicode compacta."""
    if not values:
        return "(vacío)"
    chars: list[str] = []
    for value in values:
        normalized = max(0.0, min(1.0, value / 8.0))
        idx = min(len(SPARK_BARS) - 1, int(normalized * len(SPARK_BARS)))
        chars.append(SPARK_BARS[idx])
    return "".join(chars)


def _describe_entropy(entropy: float, family: FileFamily) -> str:
    """Explica la entropía en lenguaje simple para cualquiera."""
    if entropy >= 7.7:
        if family in (FileFamily.IMAGE, FileFamily.ARCHIVE):
            return "alta (normal en datos comprimidos, revisa bloques)"
        return "muy alta (posible archivo cifrado o comprimido)"
    if entropy >= 6.0:
        return "media-alta (mezcla de datos y estructura)"
    if entropy >= 3.5:
        return "media (texto o estructura normal)"
    return "baja (muy repetitivo o texto simple)"


def _severity_label(severity: Severity) -> Text:
    if severity == Severity.CRITICAL:
        return Text("CRÍTICO", style=RICH_THEME["crit"])
    if severity == Severity.WARNING:
        return Text("AVISO", style=RICH_THEME["warn"])
    return Text("INFO", style=RICH_THEME["info"])


def print_triage_report(report: AnalysisReport, console: Console) -> None:
    """Muestra un resumen fácil de leer: archivo, hallazgos y qué hacer ahora."""
    ident = report.identity
    family_es = FAMILY_LABELS.get(ident.family, ident.family.value)
    ext_shown = ident.actual_extension or "(sin extensión)"

    if ident.is_mismatch:
        verdict = (
            f"[{RICH_THEME['crit']}]DISFRAZADO — dice ser {ext_shown}, "
            f"pero realmente es {ident.format_name}[/]"
        )
    else:
        verdict = f"[{RICH_THEME['ok']}]COINCIDE — es un {ident.format_name} válido[/]"

    ent_desc = _describe_entropy(report.entropy.global_entropy, ident.family)
    spark = render_entropy_sparkline(report.entropy.block_values)

    summary = Table.grid(padding=(0, 2))
    summary.add_column(style=RICH_THEME["title"], no_wrap=True)
    summary.add_column(style=RICH_THEME["bone"])
    summary.add_row("Archivo", f"[bold]{report.file_name}[/]  [{RICH_THEME['muted']}]• {format_size(report.size_bytes)} ({report.size_bytes:,} bytes)[/]")
    summary.add_row("Tipo real", f"{ident.format_name} ({family_es})  •  {verdict}")
    summary.add_row("Firma (magic)", f"{ident.magic_hex or '(ninguna)'}")
    summary.add_row("Entropía", f"{report.entropy.global_entropy:.2f}/8.00  {spark}  [{RICH_THEME['muted']}]({ent_desc})[/]")
    summary.add_row("SHA-256", f"[{RICH_THEME['muted']}]{report.sha256[:28]}...[/]")

    console.print(
        Panel(
            summary,
            title=f"[{RICH_THEME['title']}]† RESUMEN DEL ARCHIVO †[/]",
            border_style=RICH_THEME["border_accent"],
            box=box.ROUNDED,
            padding=(0, 2),
        )
    )

    findings_table = Table(
        title="¿Qué encontramos?",
        title_style=RICH_THEME["title"],
        box=box.SIMPLE_HEAVY,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
        expand=True,
    )
    findings_table.add_column("Nivel", no_wrap=True, width=8)
    findings_table.add_column("Área", style=RICH_THEME["muted"], no_wrap=True, width=13)
    findings_table.add_column("Hallazgo", style=RICH_THEME["bone"])
    findings_table.add_column("Detalle", style=RICH_THEME["muted"])

    if report.findings:
        for item in report.findings:
            area = CATEGORY_LABELS.get(item.category, item.category)
            findings_table.add_row(
                _severity_label(item.severity),
                area,
                item.title,
                item.detail,
            )
    else:
        findings_table.add_row(
            Text("OK", style=RICH_THEME["ok"]),
            "General",
            "Sin anomalías obvias en la cabecera",
            "Prueba buscar texto oculto, extraer datos o abrir filtros visuales.",
        )

    console.print(findings_table)

    actions_table = Table(
        title="¿Qué quieres hacer ahora?",
        title_style=RICH_THEME["title"],
        box=box.ROUNDED,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
        expand=True,
    )
    actions_table.add_column("Opción", justify="center", style=RICH_THEME["title"], width=7)
    actions_table.add_column("Acción", style=RICH_THEME["bone"])
    actions_table.add_column("Para qué sirve", style=RICH_THEME["muted"])

    for index, action in enumerate(report.actions, start=1):
        actions_table.add_row(f"[{index}]", action.label, action.reason)

    console.print(actions_table)
