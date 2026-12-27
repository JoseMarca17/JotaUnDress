# JotaUndress (`jud`)

Modular CTF forensics and steganography triage engine with a **gothic-dark CLI** and an upcoming **single-window visual lab** (PySide6 + NumPy).

> Strip every file down to the bone.

---

## Core Design

- **Magic-byte routing:** Detects the real file format from binary signatures, never trusting the filename extension.
- **2-Phase workflow:**
  1. **Phase 1 (fast triage):** Instant identity check, `MISMATCH` alerts, global & block Shannon entropy, polyglot hints, and recommended next steps.
  2. **Phase 2 (deep / visual):** Strings & zero-width scan, validated carving, PNG/JPEG/BMP/GIF inspection, ZIP/PDF/Office analysis, audio spectrogram, and a modern single-window filter viewer (`[gui]`).
- **Independent & clean:** Zero coupling to external projects, typed dataclasses (`AnalysisReport` / `Finding`), `--json` support from day one, and optional heavy dependencies.

---

## Visual Identity

- **Palette:** Razor Crimson (`#e11d48`), Deep Blood Rose (`#881337`), Iron Ash (`#52525b`), Bone Silver (`#e4e4e7`), Obsidian (`#09090b`).
- **Terminal:** Animated glitch-reveal banner (`NO_COLOR` respected) + clean `Rich` tables.
- **GUI (planned, single window):** `PySide6` with centralized QSS in `src/jud/ui/theme.py`.

---

## Quick Start

```bash
pip install -e ".[dev]"
jud reto.png
jud reto.png --json
jud reto.png -i
pytest
```

Optional extras for upcoming milestones:

```bash
pip install -e ".[gui]"    # PySide6 + NumPy + Pillow (Visual Lab)
pip install -e ".[audio]"  # NumPy + SciPy + Matplotlib (Spectrogram)
```

---

## Project Layout

```text
jotaundress/
├── pyproject.toml
├── .gitignore
├── src/jud/
│   ├── cli.py              # Typer CLI & interactive menu
│   ├── models.py           # Unified Finding / AnalysisReport models
│   ├── core/
│   │   ├── detector.py     # Magic bytes, mismatch, polyglot, block entropy
│   │   ├── engine.py       # Phase-1 triage orchestrator
│   │   └── analyzers/      # Format-specific analyzers (next phases)
│   ├── ui/
│   │   ├── theme.py        # Shared gothic palette (Rich + Qt QSS)
│   │   └── tables.py       # Rich triage report rendering
│   └── utils/
│       ├── banner.py       # Animated gothic-hacker ASCII banner
│       └── io.py           # Safe file reading, SHA-256, ./jud_out/
└── tests/
```

---

## Roadmap

- [x] **Base:** Project skeleton, gothic CLI banner & theme, unified models, magic-byte detector, block entropy, Phase-1 triage & tests.
- [x] **v0.1:** Strings/zero-width scanner, validated carver (`./jud_out/`), PNG/JPEG/BMP/GIF analyzer (`IHDR` CRC brute, `zTXt`, tail).
- [x] **v0.2:** NumPy filter engine + single-window `PySide6` Visual Lab (StegOnline++) & LSB extractor.
- [x] **v0.3:** ZIP (pseudo-encryption + repair, AES/ZipCrypto), PDF (`%%EOF`, `FlateDecode`, invisible text), Office XML/media.
- [x] **v0.4:** Audio lab (spectrogram, WAV LSB, DTMF Goertzel) & optional wrappers (`zsteg`, `steghide`, `stegseek`, `exiftool`).

