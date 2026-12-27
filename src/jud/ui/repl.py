"""Interactive gothic REPL for JotaUndress (jud).

Combines an animated gothic banner, a rich welcome dashboard, numbered quick
actions from Phase-1 triage, and slash commands against the active target.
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
    """Tracks the currently loaded target file and its latest triage report."""

    target: Path | None = None
    report: AnalysisReport | None = None


def parse_repl_line(line: str) -> tuple[str, list[str]]:
    """Split a REPL line into (command, args).

    Bare inputs without a leading '/' are treated as file paths for `open`.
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


def _print_welcome_card(console: Console) -> None:
    """Display a framed gothic welcome card with quick tips and tool status."""
    tools_status = available_tools()
    ready = [name for name, path in tools_status.items() if path]
    tools_label = (
        f"[{RICH_THEME['ok']}]{', '.join(ready)}[/]"
        if ready
        else f"[{RICH_THEME['muted']}]none detected (optional)[/]"
    )

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=RICH_THEME["title"], no_wrap=True)
    grid.add_column(style=RICH_THEME["bone"])
    grid.add_row("Mode", "Interactive Forensics & Steganography Console")
    grid.add_row("Quick Start", "Paste/drop a file path directly to run Phase-1 triage")
    grid.add_row("Shortcuts", "Type [bold #e11d48]1..N[/] to run a recommended step, or [bold #e4e4e7]/help[/]")
    grid.add_row("Ext. Tools", tools_label)

    console.print(
        Panel(
            grid,
            title=f"[{RICH_THEME['title']}]† INTERACTIVE SESSION v{__version__} †[/]",
            border_style=RICH_THEME["border_accent"],
            box=box.HEAVY,
            padding=(0, 2),
        )
    )
    console.print()


def _print_help(console: Console) -> None:
    table = Table(
        title="† jud interactive commands †",
        title_style=RICH_THEME["title"],
        box=box.SIMPLE_HEAVY,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
        expand=True,
    )
    table.add_column("Group", style=RICH_THEME["muted"], no_wrap=True, width=10)
    table.add_column("Command", style=RICH_THEME["title"], no_wrap=True, width=18)
    table.add_column("Description", style=RICH_THEME["bone"])

    commands = (
        ("Archivo", "<file_path>", "Load a file and run Phase-1 triage immediately"),
        ("Archivo", "/open <file>", "Switch the active file and run triage"),
        ("Archivo", "/clear", "Unload the active target"),
        ("Análisis", "/triage", "Re-run Phase-1 triage on the active file"),
        ("Análisis", "1..N", "Run a numbered step from the recommended actions table"),
        ("Análisis", "/strings", "Scan flags, URLs, Base64, hex, and zero-width chars"),
        ("Análisis", "/carve", "Extract tail and validated embedded signatures to ./jud_out/"),
        ("Visual", "/viewer", "Open the single-window PySide6 Visual Lab"),
        ("Repair", "/repair-zip", "Clear pseudo-encryption flags on the active ZIP"),
        ("Sistema", "/tools", "Check optional external tools (zsteg, steghide, exiftool)"),
        ("Sistema", "/banner", "Replay the gothic animated banner"),
        ("Sistema", "/help", "Show this command table"),
        ("Sistema", "/quit", "Exit interactive mode"),
    )
    for group, cmd, desc in commands:
        table.add_row(group, cmd, desc)

    console.print(table)


def _require_target(state: ReplState, console: Console) -> Path | None:
    if state.target is None:
        console.print(
            f"[{RICH_THEME['warn']}]No active file.[/] "
            "Paste a path or run [bold #e4e4e7]/open <file>[/]."
        )
        return None
    return state.target


def _load_target(state: ReplState, path_str: str, console: Console) -> None:
    target = Path(path_str).expanduser().resolve()
    try:
        report = run_triage(target)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[{RICH_THEME['crit']}]Error:[/] {exc}")
        return

    state.target = target
    state.report = report
    print_triage_report(report, console)


def _run_strings(target: Path, console: Console) -> None:
    res = scan_strings(read_file_bytes(target))
    summary = (
        f"total={res.total_extracted} • flags={len(res.flags)} • urls={len(res.urls)} "
        f"• b64={len(res.base64_candidates)} • hex={len(res.hex_candidates)} "
        f"• zero-width={res.zero_width_count} • trailing-ws={res.trailing_ws_lines}"
    )
    console.print(Panel(summary, title=f"[{RICH_THEME['title']}]STRINGS SCAN[/]", border_style=RICH_THEME["border"]))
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
        console.print(f"[{RICH_THEME['muted']}]No appended tail or embedded signatures found.[/]")
        return
    written = extract_hits(data, hits)
    for path in written:
        console.print(f"  [{RICH_THEME['ok']}]EXTRACTED[/] {path}")
    console.print(
        f"[{RICH_THEME['muted']}]Tip: paste an extracted path above (or [/]"
        f"[bold #e4e4e7]/open <path>[/][{RICH_THEME['muted']}] ) to inspect it next.[/]"
    )


def _print_tools(console: Console) -> None:
    table = Table(
        title="Optional External Tools",
        title_style=RICH_THEME["title"],
        box=box.SIMPLE_HEAVY,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
    )
    table.add_column("Tool", style=RICH_THEME["bone"])
    table.add_column("Status")
    table.add_column("Path", style=RICH_THEME["muted"])
    for name, path in available_tools().items():
        if path:
            table.add_row(name, f"[{RICH_THEME['ok']}]OK[/]", path)
        else:
            table.add_row(name, f"[{RICH_THEME['warn']}]MISSING[/]", "-")
    console.print(table)


def _prompt_header(state: ReplState) -> Text:
    """Build a styled prompt line showing active file identity, size, and entropy."""
    header = Text()
    header.append("╭─ ", style=RICH_THEME["border_accent"])
    header.append("† jud ", style=RICH_THEME["title"])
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
            f"• 1-{len(state.report.actions)} or /help",
            style=RICH_THEME["muted"],
        )
    else:
        header.append("• drop file path or /help", style=RICH_THEME["muted"])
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
        console.print(f"[{RICH_THEME['ok']}]REPAIRED[/] {dest}")
    else:
        console.print(
            f"[{RICH_THEME['warn']}]Action '{action_id}' can be invoked via "
            "CLI subcommands or API (see /help).[/]"
        )


def start_repl(
    console: Console,
    initial_target: Path | None = None,
    animate_banner: bool = True,
    show_header: bool = True,
) -> None:
    """Run the interactive JotaUndress REPL loop."""
    if show_header:
        show_banner(version=__version__, animate=animate_banner)
        _print_welcome_card(console)

    state = ReplState()
    if initial_target is not None:
        _load_target(state, str(initial_target), console)

    while True:
        try:
            console.print(_prompt_header(state))
            line = input("╰─❯ ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print(f"\n[{RICH_THEME['muted']}]Stay sharp in the dark. †[/]")
            break

        if not line:
            continue

        # Allow running recommended next-step numbers directly (e.g. "1", "2").
        if line.isdigit() and state.report is not None and state.target is not None:
            idx = int(line) - 1
            if 0 <= idx < len(state.report.actions):
                _dispatch_action(state.report.actions[idx].action_id, state.target, console)
                continue
            console.print(
                f"[{RICH_THEME['warn']}]Step '{line}' out of range "
                f"(1-{len(state.report.actions)}).[/]"
            )
            continue

        cmd, args = parse_repl_line(line)

        if cmd in ("quit", "exit", "q"):
            console.print(f"[{RICH_THEME['muted']}]Exiting jud. †[/]")
            break
        if cmd in ("help", "h", "?"):
            _print_help(console)
        elif cmd == "banner":
            show_banner(version=__version__, animate=True)
        elif cmd == "open":
            if not args:
                console.print(f"[{RICH_THEME['warn']}]Usage:[/] /open <file>")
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
        elif cmd == "clear":
            state.target = None
            state.report = None
            console.print(f"[{RICH_THEME['muted']}]Active target cleared.[/]")
        else:
            console.print(
                f"[{RICH_THEME['warn']}]Unknown command '/{cmd}'.[/] "
                "Try [bold #e4e4e7]/help[/]."
            )
