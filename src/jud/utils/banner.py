"""Animated gothic-hacker ASCII banner for JotaUndress (jud). Zero dependencies."""

from __future__ import annotations

import os
import random
import shutil
import sys
import time

FULL_ART = r"""
     ██╗ ██████╗ ████████╗ █████╗ ██╗   ██╗███╗   ██╗██████╗ ██████╗ ███████╗███████╗███████╗
     ██║██╔═══██╗╚══██╔══╝██╔══██╗██║   ██║████╗  ██║██╔══██╗██╔══██╗██╔════╝██╔════╝██╔════╝
     ██║██║   ██║   ██║   ███████║██║   ██║██╔██╗ ██║██║  ██║██████╔╝█████╗  ███████╗███████╗
██   ██║██║   ██║   ██║   ██╔══██║██║   ██║██║╚██╗██║██║  ██║██╔══██╗██╔══╝  ╚════██║╚════██║
╚█████╔╝╚██████╔╝   ██║   ██║  ██║╚██████╔╝██║ ╚████║██████╔╝██║  ██║███████╗███████║███████║
 ╚════╝  ╚═════╝    ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝
""".strip("\n").splitlines()

# Compact big banner for narrow terminals (44-92 columns) so it never collapses to 1 line.
COMPACT_ART = r"""
     ██╗ ██╗   ██╗ ██████╗
     ██║ ██║   ██║ ██╔══██╗
     ██║ ██║   ██║ ██║  ██║
██   ██║ ██║   ██║ ██║  ██║
╚█████╔╝ ╚██████╔╝ ██████╔╝
 ╚════╝   ╚═════╝  ╚═════╝
""".strip("\n").splitlines()

FULL_WIDTH = max(len(line) for line in FULL_ART)
COMPACT_WIDTH = max(len(line) for line in COMPACT_ART)
GLITCH_CHARS = "†‡░▒▓×/\\01#*"

# Palette: Gothic Crimson -> Deep Blood Rose (distinct from purple/magenta)
START_RGB = (225, 29, 72)   # razor crimson
END_RGB = (136, 19, 55)     # dried wine / dark rose
ASH_RGB = (82, 82, 91)      # iron ash
BONE_RGB = (228, 228, 231)  # bone silver


def _fg(text: str, rgb: tuple[int, int, int], enabled: bool) -> str:
    if not enabled:
        return text
    r, g, b = rgb
    return f"\033[38;2;{r};{g};{b}m{text}\033[0m"


def _gradient_rgb(step: int, total: int) -> tuple[int, int, int]:
    ratio = step / max(total - 1, 1)
    return (
        int(START_RGB[0] + (END_RGB[0] - START_RGB[0]) * ratio),
        int(START_RGB[1] + (END_RGB[1] - START_RGB[1]) * ratio),
        int(START_RGB[2] + (END_RGB[2] - START_RGB[2]) * ratio),
    )


def _ornament_rule(width: int) -> str:
    center = " ◆ JUD ◆ "
    side_len = max(2, (width - len(center)) // 2)
    return ("━" * side_len) + center + ("━" * side_len)


def _render_lines(lines: list[str], animate: bool, color_on: bool) -> None:
    for idx, line in enumerate(lines):
        rgb = _gradient_rgb(idx, len(lines))
        if animate and color_on:
            for noise_level in (0.55, 0.25, 0.08):
                glitched = "".join(
                    random.choice(GLITCH_CHARS)
                    if ch != " " and random.random() < noise_level
                    else ch
                    for ch in line
                )
                print("\r" + _fg(glitched, rgb, color_on), end="", flush=True)
                time.sleep(0.025)
            print("\r", end="")
        print(_fg(line, rgb, color_on))


def show_banner(version: str = "0.1.0", animate: bool = True) -> None:
    """Render the JotaUndress gothic banner, adapting cleanly to terminal width."""
    if os.name == "nt":
        os.system("")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    is_tty = sys.stdout.isatty()
    color_on = is_tty and "NO_COLOR" not in os.environ
    term_width = shutil.get_terminal_size(fallback=(100, 24)).columns

    if term_width >= FULL_WIDTH:
        _render_lines(FULL_ART, animate, color_on)
        rule_width = FULL_WIDTH
    elif term_width >= COMPACT_WIDTH + 6:
        _render_lines(COMPACT_ART, animate, color_on)
        rule_width = max(COMPACT_WIDTH + 16, min(term_width - 2, 54))
    else:
        tag = f"† JOTAUNDRESS v{version} †"
        print(_fg(tag, START_RGB, color_on))
        print(_fg("Forensics & Steganography Engine :: by j0t4x17", BONE_RGB, color_on))
        return

    rule = _ornament_rule(rule_width)
    print(_fg(rule, ASH_RGB, color_on))
    print(
        _fg("  [†]", START_RGB, color_on)
        + _fg(f" JOTAUNDRESS v{version} ", BONE_RGB, color_on)
        + _fg("::", ASH_RGB, color_on)
        + _fg(" by j0t4x17 ", BONE_RGB, color_on)
        + _fg("::", ASH_RGB, color_on)
        + _fg(" strip every file down to the bone", (161, 161, 170), color_on)
    )
    print(_fg("━" * len(rule), ASH_RGB, color_on))
