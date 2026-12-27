"""Interactive gothic REPL for JotaUndress (jud).

Keeps CLI flags as the primary workflow, while letting you stay in a session,
drop file paths directly, and run forensic commands against the active target.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shlex

from rich import box
from rich.console import Console
from rich.table import Table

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
from jud.utils.io import ensure_output_dir, read_file_bytes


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


def _print_help(console: Console) -> None:
    table = Table(
        title="† jud interactive commands †",
        title_style=RICH_THEME["title"],
        box=box.SIMPLE_HEAVY,
        border_style=RICH_THEME["border"],
        header_style=RICH_THEME["header"],
    )
    table.add_column("Command", style=RICH_THEME["title"], no_wrap=True)
    table.add_column("Description", style=RICH_THEME["bone"])

    commands = (
        ("<file_path>", "Load a file and run Phase-1 triage immediately"),
        ("/open <file>", "Switch the active file and run triage"),
        ("/triage", "Re-run Phase-1 triage on the active file"),
        ("/strings", "Scan flags, URLs, Base64, hex, and zero-width chars"),
        ("/carve", "Extract tail and validated embedded signatures to ./jud_out/"),
        ("/viewer", "Open the single-window PySide6 Visual Lab"),
        ("/repair-zip", "Clear pseudo-encryption flags on the active ZIP"),
        ("/tools", "Check optional external tools (zsteg, steghide, exiftool)"),
        ("/clear", "Unload the active target"),
        ("/help", "Show this command table"),
        ("/quit", "Exit interactive mode"),
    )
    for cmd, desc in commands:
        table.add_row(cmd, desc)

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
    console.print(f"[{RICH_THEME['muted']}]Tip: run /open <extracted_path> to keep digging.[/]")


def _print_tools(console: Console) -> None:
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


def _prompt_header(state: ReplState) -> str:
    if state.report is not None:
        ident = state.report.identity
        return (
            f"[{RICH_THEME['border_accent']}]╭─[/] "
            f"[{RICH_THEME['title']}]jud[/] "
            f"[{RICH_THEME['muted']}]• {state.report.file_name} ({ident.format_name}) • /help[/]"
        )
    return (
        f"[{RICH_THEME['border_accent']}]╭─[/] "
        f"[{RICH_THEME['title']}]jud[/] "
        f"[{RICH_THEME['muted']}]• drop file path or /help[/]"
    )


def start_repl(
    console: Console,
    initial_target: Path | None = None,
    animate_banner: bool = True,
) -> None:
    """Run the interactive JotaUndress REPL loop."""
    show_banner(version=__version__, animate=animate_banner)
    console.print(
        f"[{RICH_THEME['muted']}]Interactive mode ready. "
        "Type a file path to triage, or [/][bold #e4e4e7]/help[/][#a1a1aa] for commands.[/]\n"
    )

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

        cmd, args = parse_repl_line(line)

        if cmd in ("quit", "exit", "q"):
            console.print(f"[{RICH_THEME['muted']}]Exiting jud. †[/]")
            break
        if cmd in ("help", "h", "?"):
            _print_help(console)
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
                from jud.ui.viewer import launch_viewer

                try:
                    launch_viewer(target)
                except RuntimeError as exc:
                    console.print(f"[{RICH_THEME['crit']}]Error:[/] {exc}")
        elif cmd == "repair-zip":
            target = _require_target(state, console)
            if target is not None:
                repaired = repair_zip_pseudo_encryption(read_file_bytes(target))
                dest = ensure_output_dir() / f"{target.stem}_repaired.zip"
                dest.write_bytes(repaired)
                console.print(f"[{RICH_THEME['ok']}]REPAIRED[/] {dest}")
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

