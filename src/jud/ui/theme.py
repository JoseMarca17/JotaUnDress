"""Centralized gothic-rock dark theme shared by Rich CLI and the PySide6 GUI."""

from __future__ import annotations

# Core hex palette: obsidian, charcoal iron, bone silver, razor crimson, antique gold.
PALETTE = {
    "bg_void": "#09090b",
    "bg_panel": "#111115",
    "bg_card": "#18181d",
    "border": "#2d2d35",
    "border_active": "#e11d48",
    "text_primary": "#e4e4e7",
    "text_muted": "#a1a1aa",
    "accent_crimson": "#e11d48",
    "accent_blood": "#9f1239",
    "accent_gold": "#d97706",
    "accent_silver": "#cbd5e1",
    "status_ok": "#10b981",
    "status_warn": "#f59e0b",
    "status_crit": "#f43f5e",
}

# Rich styling tokens used by src/jud/ui/tables.py
RICH_THEME = {
    "border": "#3f3f46",
    "border_accent": "#be123c",
    "header": "bold #fda4af",
    "title": "bold #e11d48",
    "muted": "#a1a1aa",
    "bone": "#e4e4e7",
    "ok": "bold #10b981",
    "warn": "bold #f59e0b",
    "crit": "bold #f43f5e",
    "info": "#cbd5e1",
}


def build_qt_stylesheet() -> str:
    """Return the QSS stylesheet for the single-window gothic visual lab."""
    p = PALETTE
    return f"""
    QMainWindow, QWidget {{
        background-color: {p['bg_void']};
        color: {p['text_primary']};
        font-family: 'JetBrains Mono', 'Fira Code', 'Inter', sans-serif;
        font-size: 13px;
    }}
    QFrame#card, QFrame#sidebar, QFrame#topbar {{
        background-color: {p['bg_panel']};
        border: 1px solid {p['border']};
        border-radius: 10px;
    }}
    QLabel#brandTitle {{
        color: {p['accent_crimson']};
        font-size: 18px;
        font-weight: 700;
        letter-spacing: 2px;
    }}
    QLabel#badgeMismatch {{
        background-color: #4c0519;
        color: #fda4af;
        border: 1px solid {p['accent_crimson']};
        border-radius: 6px;
        padding: 3px 8px;
        font-weight: 600;
    }}
    QPushButton {{
        background-color: {p['bg_card']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        padding: 8px 14px;
    }}
    QPushButton:hover {{
        border-color: {p['accent_crimson']};
        color: #ffffff;
    }}
    QPushButton:pressed {{
        background-color: {p['accent_blood']};
    }}
    QStatusBar {{
        background-color: {p['bg_panel']};
        border-top: 1px solid {p['border']};
        color: {p['text_muted']};
    }}
    """

