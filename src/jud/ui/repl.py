"""Consola interactiva de JotaUndress (jud) inspirada en la claridad de juf.

Muestra un resumen claro en español de todo lo que puedes hacer, permite pegar
o arrastrar la ruta de un archivo directamente y te guía paso a paso con
opciones numeradas (1, 2, 3...) o comandos slash (/strings, /carve, /viewer...).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shlex

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from jud import __version__
from jud.core.analyzers.archive import repair_zip_pseudo_encryption
from jud.core.carver import extract_hits, scan_embedded
from jud.core.detector import detect_identity
from jud.core.engine import run_triage
from jud.core.runners import available_tools
from jud.core.strings_scan import scan_strings
from jud.models import AnalysisReport
from jud.ui.tables import print_triage_report
from jud.ui.theme import RICH_THEME
from jud.utils.banner import show_banner
from jud.utils.io import ensure_output_dir, format_size, read_file_bytes


@dataclass(slots=True)
class ReplState:
    """Guarda el archivo activo y su último reporte de triage."""

    target: Path | None = None
    report: AnalysisReport | None = None


def parse_repl_line(line: str) -> tuple[str, list[str]]:
    """Separa una línea del REPL en (comando, argumentos).

    Si no empieza con '/', se interpreta como ruta de archivo para `open`.
    """
    stripped = line.strip()
    if not stripped:
        return "", []
    if not stripped.startswith("/"):
        try:
            parts = shlex.split(stripped)
        except ValueError:
            parts = [stripped]
        return "open", parts

    try:
        parts = shlex.split(stripped[1:])
    except ValueError:
        parts = stripped[1:].split()

    if not parts:
        return "help", []
    return parts[0].lower(), parts[1:]


def _print_repl_welcome(console: Console) -> None:
    """Muestra una tarjeta clara estilo juf con todo lo que puedes hacer en jud."""
    tools_status = available_tools()
    ready = [name for name, path in tools_status.items() if path]
    tools_text = ", ".join(ready) if ready else "ninguna detectada (opcional)"

    tips = Text()
    tips.append("  Pega o arrastra la ", style=RICH_THEME["muted"])
    tips.append("ruta de un archivo", style="bold #e11d48")
    tips.append(" para analizarlo al instante, o usa estos comandos:\n\n", style=RICH_THEME["muted"])

    items = (
        ("/open <ruta> ", "cargar un archivo (si no pones ruta, te la pide)"),
        ("/triage      ", "volver a mostrar el resumen completo del archivo"),
        ("/strings     ", "buscar flags, URLs, Base64, hex y texto invisible"),
        ("/carve       ", "extraer archivos escondidos al final o embebidos"),
        ("/viewer      ", "analizar por filtros visuales (Visual Lab StegOnline++)"),
        ("/repair-zip  ", "reparar ZIP con falso cifrado (pseudo-encryption)"),
        ("/tools       ", "ver herramientas externas (zsteg, steghide, exiftool)"),
        ("/banner      ", "volver a mostrar el banner animado"),
        ("/clear       ", "limpiar la pantalla"),
        ("/exit        ", "salir de jud"),
    )
    for cmd, desc in items:
        tips.append(f"  {cmd}", style="bold #fda4af")
        tips.append(f" {desc}\n", style=RICH_THEME["bone"])

    tips.append("\n  Tip: ", style=RICH_THEME["muted"])
    tips.append(
        "después de cargar un archivo, escribe el número (1, 2, 3...) para lanzar cada paso.\n",
        style="#cbd5e1",
    )
    tips.append("  Herramientas externas: ", style=RICH_THEME["muted"])
    tips.append(tools_text, style=RICH_THEME["ok"] if ready else RICH_THEME["muted"])

    console.print(
        Panel(
            tips,
            title=f"[bold #e11d48]jud v{__version__}[/] [{RICH_THEME['muted']}]• consola interactiva[/]",
            border_style=RICH_THEME["border_accent"],
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def _print_help(console: Console) -> None:
    """Reutiliza la tarjeta clara de ayuda dentro del REPL."""
    _print_repl_welcome(console)


def _require_target(state: ReplState, console: Console) -> Path | None:
    if state.target is None:
        console.print(
            f"[{RICH_THEME['warn']}]Aún no hay ningún archivo cargado.[/] "
            "Pega una ruta o escribe [bold #e4e4e7]/open[/]."
        )
        return None
    return state.target


def _load_target(state: ReplState, path_str: str, console: Console) -> None:
    cleaned = path_str.strip().strip("'\"")
    target = Path(cleaned).expanduser().resolve()
    try:
        report = run_triage(target)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[{RICH_THEME['crit']}]Error:[/] {exc}")
        return

    state.target = target
    state.report = report
    console.print()
    print_triage_report(report, console)
    console.print(
        f"[{RICH_THEME['muted']}]  → Escribe el número de una opción "
        f"([bold #e11d48]1-{len(report.actions)}[/]), "
        "[/][bold #e4e4e7]0[/][#a1a1aa] para cambiar archivo, o [/]"
        "[bold #e4e4e7]/help[/][#a1a1aa].[/]"
    )


def _run_strings(target: Path, console: Console) -> None:
    res = scan_strings(read_file_bytes(target))
    summary = (
        f"Total extraídos: {res.total_extracted}  •  Flags: {len(res.flags)}  •  "
        f"URLs: {len(res.urls)}  •  Base64: {len(res.base64_candidates)}  •  "
        f"Hex: {len(res.hex_candidates)}\n"
        f"Caracteres invisibles (zero-width): {res.zero_width_count}  •  "
        f"Líneas con espacios finales: {res.trailing_ws_lines}"
    )
    console.print(
        Panel(
            summary,
            title=f"[{RICH_THEME['title']}]BÚSQUEDA DE TEXTO OCULTO[/]",
            border_style=RICH_THEME["border"],
            box=box.ROUNDED,
        )
    )
    if not (res.flags or res.urls or res.base64_candidates or res.hex_candidates):
        console.print(f"[{RICH_THEME['muted']}]  No aparecieron patrones llamativos.[/]")
        return
    for hit in res.flags[:20]:
        console.print(f"  [{RICH_THEME['crit']}]FLAG[/] 0x{hit.offset:X} ({hit.encoding}): {hit.value}")
    for hit in res.urls[:15]:
        console.print(f"  [{RICH_THEME['info']}]URL [/] 0x{hit.offset:X}: {hit.value}")
    for hit in res.base64_candidates[:10]:
        console.print(f"  [{RICH_THEME['warn']}]B64 [/] 0x{hit.offset:X}: {hit.value[:100]}")


def _run_carve(target: Path, console: Console) -> None:
    data = read_file_bytes(target)
    ident = detect_identity(data, target.name)
    hits = scan_embedded(data, ident.format_name)
    if not hits:
        console.print(
            f"[{RICH_THEME['muted']}]No se encontraron datos extra al final ni firmas embebidas.[/]"
        )
        return
    written = extract_hits(data, hits)
    for path in written:
        console.print(f"  [{RICH_THEME['ok']}]EXTRAÍDO[/] {path}")
    console.print(
        f"[{RICH_THEME['muted']}]  Tip: pega la ruta de uno de esos archivos extraídos "
        "para seguir analizándolo.[/]"
    )


def _print_tools(console: Console) -> None:
    table = Table(
        title="Herramientas externas opcionales",
        title_style=RICH_THEME["title"],
        box=box.ROUNDED,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
    )
    table.add_column("Herramienta", style=RICH_THEME["bone"])
    table.add_column("Estado")
    table.add_column("Ruta", style=RICH_THEME["muted"])
    for name, path in available_tools().items():
        if path:
            table.add_row(name, f"[{RICH_THEME['ok']}]LISTA[/]", path)
        else:
            table.add_row(name, f"[{RICH_THEME['warn']}]NO INSTALADA[/]", "-")
    console.print(table)


def _prompt_header(state: ReplState) -> Text:
    """Construye la barra de prompt con estado del archivo activo."""
    header = Text()
    header.append("╭─ ", style=RICH_THEME["border_accent"])
    header.append("jud ", style=RICH_THEME["title"])
    if state.report is not None:
        ident = state.report.identity
        header.append(f"• {state.report.file_name} ", style=RICH_THEME["bone"])
        if ident.is_mismatch:
            header.append(
                f"[{ident.format_name} ≠ {ident.actual_extension or '?'}] ",
                style=RICH_THEME["crit"],
            )
        else:
            header.append(f"[{ident.format_name}] ", style=RICH_THEME["ok"])
        header.append(
            f"• {format_size(state.report.size_bytes)} "
            f"• H={state.report.entropy.global_entropy:.2f} "
            f"• opción 1-{len(state.report.actions)} o /comando",
            style=RICH_THEME["muted"],
        )
    else:
        header.append("• pega la ruta de un archivo o escribe /open", style=RICH_THEME["muted"])
    return header


def _dispatch_action(action_id: str, target: Path, console: Console) -> None:
    if action_id == "strings":
        _run_strings(target, console)
    elif action_id == "carve":
        _run_carve(target, console)
    elif action_id == "viewer":
        from jud.ui.viewer import launch_viewer

        try:
            launch_viewer(target)
        except RuntimeError as exc:
            console.print(f"[{RICH_THEME['crit']}]Error:[/] {exc}")
    elif action_id == "repair_zip":
        repaired = repair_zip_pseudo_encryption(read_file_bytes(target))
        dest = ensure_output_dir() / f"{target.stem}_repaired.zip"
        dest.write_bytes(repaired)
        console.print(f"[{RICH_THEME['ok']}]REPARADO[/] {dest}")
    elif action_id == "spectrogram":
        from jud.core.analyzers.audio import save_spectrogram

        try:
            dest = save_spectrogram(target)
            console.print(f"[{RICH_THEME['ok']}]ESPECTROGRAMA[/] guardado en {dest}")
        except RuntimeError as exc:
            console.print(f"[{RICH_THEME['crit']}]Error:[/] {exc}")
    else:
        console.print(
            f"[{RICH_THEME['warn']}]La opción '{action_id}' está disponible "
            "desde sus subcomandos o API (revisa /help).[/]"
        )


def start_repl(
    console: Console,
    initial_target: Path | None = None,
    animate_banner: bool = True,
    show_header: bool = True,
) -> None:
    """Inicia el bucle interactivo guiado de JotaUndress."""
    if show_header:
        show_banner(version=__version__, animate=animate_banner)
        _print_repl_welcome(console)

    state = ReplState()
    if initial_target is not None:
        _load_target(state, str(initial_target), console)

    while True:
        try:
            console.print(_prompt_header(state))
            line = input("╰─❯ ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print(f"\n[{RICH_THEME['muted']}]Nos vemos en las sombras. †[/]")
            break

        if not line:
            continue

        # Permite elegir opciones numeradas tras un triage (1..N) o 0 para cambiar archivo.
        if line == "0":
            try:
                new_path = input("  Ruta del archivo: ").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if new_path:
                _load_target(state, new_path, console)
            continue

        if line.isdigit() and state.report is not None and state.target is not None:
            idx = int(line) - 1
            if 0 <= idx < len(state.report.actions):
                _dispatch_action(state.report.actions[idx].action_id, state.target, console)
                continue
            console.print(
                f"[{RICH_THEME['warn']}]Opción '{line}' fuera de rango "
                f"(usa 1-{len(state.report.actions)} o 0 para cambiar archivo).[/]"
            )
            continue

        cmd, args = parse_repl_line(line)

        if cmd in ("quit", "exit", "q"):
            console.print(f"[{RICH_THEME['muted']}]Saliendo de jud. †[/]")
            break
        if cmd in ("help", "h", "?"):
            _print_help(console)
        elif cmd == "banner":
            show_banner(version=__version__, animate=True)
        elif cmd == "clear":
            console.clear()
            show_banner(version=__version__, animate=False)
            _print_repl_welcome(console)
        elif cmd == "open":
            if not args:
                try:
                    chosen = input("  Ruta del archivo: ").strip()
                except (EOFError, KeyboardInterrupt):
                    continue
                if chosen:
                    _load_target(state, chosen, console)
            else:
                _load_target(state, " ".join(args), console)
        elif cmd == "triage":
            target = _require_target(state, console)
            if target is not None:
                _load_target(state, str(target), console)
        elif cmd == "strings":
            target = _require_target(state, console)
            if target is not None:
                _run_strings(target, console)
        elif cmd == "carve":
            target = _require_target(state, console)
            if target is not None:
                _run_carve(target, console)
        elif cmd == "viewer":
            target = _require_target(state, console)
            if target is not None:
                _dispatch_action("viewer", target, console)
        elif cmd == "repair-zip":
            target = _require_target(state, console)
            if target is not None:
                _dispatch_action("repair_zip", target, console)
        elif cmd == "tools":
            _print_tools(console)
        else:
            console.print(
                f"[{RICH_THEME['warn']}]Comando desconocido '/{cmd}'.[/] "
                "Escribe [bold #e4e4e7]/help[/] para ver las opciones."
            )
