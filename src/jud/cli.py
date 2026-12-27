"""Typer CLI entrypoint for JotaUndress (jud)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.prompt import Prompt

from jud import __version__
from jud.core.engine import run_triage
from jud.ui.tables import print_triage_report
from jud.utils.banner import show_banner

app = typer.Typer(
    name="jud",
    help="JotaUndress (jud) - Modular forensics & steganography triage engine.",
    no_args_is_help=False,
)

console = Console()
err_console = Console(stderr=True)


def _interactive_menu(action_count: int) -> None:
    """Placeholder menu loop wired to Phase-2 modules as they land."""
    choice = Prompt.ask(
        "\n[bold #e11d48]jud>[/] Select step [dim](1-{0}, q to quit)[/]".format(action_count),
        default="q",
    ).strip().lower()

    if choice in ("q", "quit", "exit", ""):
        return

    console.print(
        f"[#f59e0b]Step [{choice}] is queued for the next module milestone "
        "(strings/carver/visual lab).[/]"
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

    if not json_output and not no_banner:
        show_banner(version=__version__, animate=not no_anim)

    if target is None:
        console.print(
            "[#a1a1aa]Usage:[/] [bold #e4e4e7]jud <file>[/]  "
            "[#a1a1aa](try[/] [bold #e4e4e7]jud --help[/] [#a1a1aa]for options)[/]"
        )
        return

    try:
        report = run_triage(target)
    except (FileNotFoundError, ValueError) as exc:
        err_console.print(f"[bold #f43f5e]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(report.to_dict(), indent=2))
        return

    print_triage_report(report, console)

    if interactive and report.actions:
        _interactive_menu(len(report.actions))


@app.command()
def version() -> None:
    """Show the current JotaUndress version."""
    console.print(f"[bold #e11d48]JotaUndress[/] v{__version__}")


if __name__ == "__main__":
    app()
