"""Smart strings scanner for CTF forensics: ASCII, UTF-16LE, flags, and zero-width chars."""

from __future__ import annotations

from dataclasses import dataclass, field
import re

ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

FLAG_RE = re.compile(r"\b(?:flag|ctf|htb|picoctf|thm|ductf|corctf|jud)\{[^}\r\n]{2,120}\}", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s'\"<>]{4,}")
BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")

ZERO_WIDTH_CODEPOINTS = (
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\ufeff",  # BOM / zero-width no-break space
)


@dataclass(slots=True)
class StringHit:
    """A single categorized string match found in a file."""

    kind: str
    value: str
    offset: int
    encoding: str = "ascii"


@dataclass(slots=True)
class StringsReport:
    """Aggregated strings scan results."""

    flags: list[StringHit] = field(default_factory=list)
    urls: list[StringHit] = field(default_factory=list)
    base64_candidates: list[StringHit] = field(default_factory=list)
    hex_candidates: list[StringHit] = field(default_factory=list)
    zero_width_count: int = 0
    trailing_ws_lines: int = 0
    total_extracted: int = 0


def _collect_matches(
    text: str,
    base_offset: int,
    encoding: str,
    report: StringsReport,
    seen: set[str],
) -> None:
    """Classify interesting CTF patterns inside a decoded string fragment."""
    for match in FLAG_RE.finditer(text):
        value = match.group(0)
        if value not in seen:
            seen.add(value)
            report.flags.append(StringHit("flag", value, base_offset + match.start(), encoding))

    for match in URL_RE.finditer(text):
        value = match.group(0)
        if value not in seen and len(report.urls) < 30:
            seen.add(value)
            report.urls.append(StringHit("url", value, base_offset + match.start(), encoding))

    for match in HEX_RE.finditer(text):
        value = match.group(0)
        if value not in seen and len(report.hex_candidates) < 20:
            seen.add(value)
            report.hex_candidates.append(StringHit("hex", value, base_offset + match.start(), encoding))

    for match in BASE64_RE.finditer(text):
        value = match.group(0)
        if value not in seen and len(report.base64_candidates) < 20:
            seen.add(value)
            report.base64_candidates.append(StringHit("base64", value, base_offset + match.start(), encoding))


def scan_strings(data: bytes, min_length: int = 4) -> StringsReport:
    """Extract ASCII/UTF-16LE strings and detect common text steganography clues."""
    report = StringsReport()
    seen: set[str] = set()

    for match in ASCII_STRING_RE.finditer(data):
        raw = match.group(0)
        if len(raw) < min_length:
            continue
        report.total_extracted += 1
        text = raw.decode("ascii", errors="ignore")
        _collect_matches(text, match.start(), "ascii", report, seen)

    for match in UTF16LE_STRING_RE.finditer(data):
        raw = match.group(0)
        if len(raw) < min_length * 2:
            continue
        report.total_extracted += 1
        text = raw.decode("utf-16le", errors="ignore")
        _collect_matches(text, match.start(), "utf-16le", report, seen)

    # Check Unicode zero-width characters and trailing whitespace lines.
    decoded_utf8 = data.decode("utf-8", errors="ignore")
    report.zero_width_count = sum(decoded_utf8.count(cp) for cp in ZERO_WIDTH_CODEPOINTS)
    if b"\n" in data:
        for line in decoded_utf8.splitlines():
            if line.endswith((" ", "\t")) and line.strip():
                report.trailing_ws_lines += 1

    return report

