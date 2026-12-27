"""Typer CLI entrypoint for JotaUndress (jud)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from jud import __version__
from jud.core.analyzers.archive import repair_zip_pseudo_encryption
from jud.core.carver import extract_hits, scan_embedded
from jud.core.detector import detect_identity
from jud.core.engine import run_triage
from jud.core.runners import available_tools
from jud.core.strings_scan import scan_strings
from jud.models import AnalysisReport
from jud.ui.repl import start_repl
from jud.ui.tables import print_triage_report
from jud.ui.theme import RICH_THEME
from jud.utils.banner import show_banner
from jud.utils.io import ensure_output_dir, read_file_bytes

app = typer.Typer(
    name="jud",
    help="JotaUndress (jud) - Modular forensics & steganography triage engine.",
    no_args_is_help=False,
)

console = Console()
err_console = Console(stderr=True)


def _print_strings_summary(target: Path) -> None:
    data = read_file_bytes(target)
    res = scan_strings(data)
    console.print(
        f"[{RICH_THEME['title']}]Strings scan[/] • total={res.total_extracted} "
        f"• flags={len(res.flags)} • urls={len(res.urls)} "
        f"• b64={len(res.base64_candidates)} • hex={len(res.hex_candidates)} "
        f"• zero-width={res.zero_width_count} • trailing-ws-lines={res.trailing_ws_lines}"
    )
    for hit in res.flags[:20]:
        console.print(f"  [{RICH_THEME['crit']}]FLAG[/] 0x{hit.offset:X} ({hit.encoding}): {hit.value}")
    for hit in res.urls[:15]:
        console.print(f"  [{RICH_THEME['info']}]URL [/] 0x{hit.offset:X}: {hit.value}")
    for hit in res.base64_candidates[:10]:
        console.print(f"  [{RICH_THEME['warn']}]B64 [/] 0x{hit.offset:X}: {hit.value[:100]}")


def _run_carve(target: Path, out_dir: Path = Path("jud_out")) -> None:
    data = read_file_bytes(target)
    ident = detect_identity(data, target.name)
    hits = scan_embedded(data, ident.format_name)
    if not hits:
        console.print("[#a1a1aa]No appended tail or validated embedded signatures found.[/]")
        return
    written = extract_hits(data, hits, out_dir)
    for path in written:
        console.print(f"  [{RICH_THEME['ok']}]EXTRACTED[/] {path}")


def _interactive_menu(report: AnalysisReport) -> None:
    """Dispatch the user's selected next step from the Phase-1 triage menu."""
    target = Path(report.file_path)
    raw = Prompt.ask(
        f"\n[bold #e11d48]jud>[/] Select step [dim](1-{len(report.actions)}, q to quit)[/]",
        default="q",
    ).strip().lower()

    if raw in ("q", "quit", "exit", ""):
        return
    if not raw.isdigit():
        err_console.print(f"[#f59e0b]Invalid selection: {raw}[/]")
        return

    idx = int(raw) - 1
    if not (0 <= idx < len(report.actions)):
        err_console.print(f"[#f59e0b]Selection out of range: {raw}[/]")
        return

    action_id = report.actions[idx].action_id
    if action_id == "strings":
        _print_strings_summary(target)
    elif action_id == "carve":
        _run_carve(target)
    elif action_id == "viewer":
        from jud.ui.viewer import launch_viewer

        try:
            launch_viewer(target)
        except RuntimeError as exc:
            err_console.print(f"[bold #f43f5e]Error:[/] {exc}")
    else:
        console.print(
            f"[#f59e0b]Action '{action_id}' is available via dedicated subcommands/API "
            "(see jud --help).[/]"
        )


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    target: Optional[Path] = typer.Argument(
        None,
        help="File to inspect during Phase-1 fast triage.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit the triage report as JSON (skips banner and menu).",
    ),
    no_banner: bool = typer.Option(
        False,
        "--no-banner",
        help="Skip the ASCII banner.",
    ),
    no_anim: bool = typer.Option(
        False,
        "--no-anim",
        help="Disable banner glitch animation.",
    ),
    interactive: bool = typer.Option(
        False,
        "--interactive",
        "-i",
        help="Prompt for the next-step menu after showing the triage report.",
    ),
) -> None:
    """Run fast Phase-1 triage on any file routed by real magic bytes."""
    if ctx.invoked_subcommand is not None:
        return

    if target is None:
        if interactive:
            start_repl(
                console,
                animate_banner=not no_anim,
                show_header=not no_banner,
            )
            return
        if not json_output and not no_banner:
            show_banner(version=__version__, animate=not no_anim)
        console.print(
            "[#a1a1aa]Usage:[/] [bold #e4e4e7]jud <file>[/]  "
            "[#a1a1aa]•[/]  [bold #e4e4e7]jud -i[/] [#a1a1aa](interactive REPL)[/]  "
            "[#a1a1aa]•[/]  [bold #e4e4e7]jud --help[/]"
        )
        return

    if interactive:
        start_repl(
            console,
            initial_target=target,
            animate_banner=not no_anim,
            show_header=not no_banner,
        )
        return

    if not json_output and not no_banner:
        show_banner(version=__version__, animate=not no_anim)

    try:
        report = run_triage(target)
    except (FileNotFoundError, ValueError) as exc:
        err_console.print(f"[bold #f43f5e]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(report.to_dict(), indent=2))
        return

    print_triage_report(report, console)


@app.command()
def repl(
    target: Optional[Path] = typer.Argument(None, help="Optional initial file to triage."),
    no_anim: bool = typer.Option(False, "--no-anim", help="Disable banner glitch animation."),
) -> None:
    """Start the interactive gothic REPL session."""
    start_repl(console, initial_target=target, animate_banner=not no_anim)


@app.command()
def strings(target: Path) -> None:
    """Scan a file for ASCII/UTF-16LE flags, URLs, Base64, hex, and zero-width chars."""
    _print_strings_summary(target)


@app.command()
def carve(
    target: Path,
    out_dir: Path = typer.Option(Path("jud_out"), "--out", "-o", help="Output directory."),
) -> None:
    """Extract appended tail data and validated embedded signatures."""
    _run_carve(target, out_dir)


@app.command()
def viewer(target: Path) -> None:
    """Open the single-window gothic Visual Lab (requires [gui] extra)."""
    from jud.ui.viewer import launch_viewer

    try:
        launch_viewer(target)
    except RuntimeError as exc:
        err_console.print(f"[bold #f43f5e]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc


@app.command("repair-zip")
def repair_zip(
    target: Path,
    out_dir: Path = typer.Option(Path("jud_out"), "--out", "-o", help="Output directory."),
) -> None:
    """Write a copy of a ZIP with pseudo-encryption flag bits cleared."""
    repaired = repair_zip_pseudo_encryption(read_file_bytes(target))
    dest = ensure_output_dir(out_dir) / f"{target.stem}_repaired.zip"
    dest.write_bytes(repaired)
    console.print(f"[{RICH_THEME['ok']}]REPAIRED[/] {dest}")


@app.command()
def tools() -> None:
    """Show which optional external CTF CLI tools are available on PATH."""
    table = Table(title="Optional External Tools", title_style=RICH_THEME["title"])
    table.add_column("Tool", style=RICH_THEME["bone"])
    table.add_column("Status")
    table.add_column("Path", style=RICH_THEME["muted"])

    for name, path in available_tools().items():
        if path:
            table.add_row(name, f"[{RICH_THEME['ok']}]OK[/]", path)
        else:
            table.add_row(name, f"[{RICH_THEME['warn']}]MISSING[/]", "-")
    console.print(table)


@app.command()
def version() -> None:
    """Show the current JotaUndress version."""
    console.print(f"[bold #e11d48]JotaUndress[/] v{__version__}")


if __name__ == "__main__":
    app()
