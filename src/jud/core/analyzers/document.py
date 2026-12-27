"""Document analyzer for PDF (streams, objects, %%EOF) and OOXML (DOCX/XLSX/PPTX)."""

from __future__ import annotations

import io
import re
import zipfile
import zlib

from jud.models import Finding, Severity

PDF_SUSPICIOUS_TOKENS: tuple[tuple[bytes, str], ...] = (
    (b"/EmbeddedFile", "Embedded file attachment inside PDF"),
    (b"/JavaScript", "Embedded JavaScript object"),
    (b"/JS", "Short JavaScript action marker"),
    (b"/OpenAction", "Automatic OpenAction trigger"),
    (b"/Launch", "External Launch action"),
    (b"/Annots", "Annotations / comments layer present"),
)

FLATE_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
MAX_DECOMPRESSED_PREVIEW = 65_536


def analyze_pdf(data: bytes) -> list[Finding]:
    """Inspect PDF EOF updates, suspicious objects, invisible text, and FlateDecode streams."""
    findings: list[Finding] = []
    if not data.startswith(b"%PDF-"):
        return findings

    eof_count = data.count(b"%%EOF")
    if eof_count > 1:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                category="pdf",
                title=f"Multiple %%EOF markers ({eof_count})",
                detail="PDF contains incremental updates; earlier revisions may hide removed content.",
            )
        )

    for token, desc in PDF_SUSPICIOUS_TOKENS:
        count = data.count(token)
        if count > 0:
            findings.append(
                Finding(
                    severity=Severity.WARNING if token in (b"/EmbeddedFile", b"/JavaScript", b"/JS") else Severity.INFO,
                    category="pdf",
                    title=f"{token.decode('ascii')} detected ({count}x)",
                    detail=desc,
                )
            )

    if b"3 Tr" in data or b"1 1 1 rg" in data or b"1 1 1 RG" in data:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                category="pdf",
                title="Possible invisible text rendering",
                detail="Found white color (1 1 1 rg/RG) or invisible render mode (3 Tr).",
            )
        )

    decoded_streams = 0
    for match in FLATE_STREAM_RE.finditer(data):
        raw_stream = match.group(1)
        try:
            decomp = zlib.decompress(raw_stream, bufsize=MAX_DECOMPRESSED_PREVIEW)
        except zlib.error:
            continue
        decoded_streams += 1
        if len(decomp) >= MAX_DECOMPRESSED_PREVIEW:
            continue
        if b"BT" in decomp and b"ET" in decomp and b"3 Tr" in decomp:
            findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    category="pdf",
                    title="Invisible text inside FlateDecode stream",
                    detail=f"Stream at offset 0x{match.start():X} uses '3 Tr' text render mode.",
                    offset=match.start(),
                )
            )

    if decoded_streams > 0:
        findings.append(
            Finding(
                severity=Severity.INFO,
                category="pdf",
                title=f"Decompressed {decoded_streams} FlateDecode stream(s)",
                detail="Use deep PDF stream dump for full text extraction.",
            )
        )

    return findings


def analyze_office(data: bytes) -> list[Finding]:
    """Open DOCX/XLSX/PPTX as ZIP and inspect media, embeddings, comments, and hidden sheets."""
    findings: list[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return [
            Finding(
                severity=Severity.WARNING,
                category="office",
                title="Malformed OOXML container",
                detail="Could not open Office document as a valid ZIP archive.",
            )
        ]

    with zf:
        names = zf.namelist()
        media = [n for n in names if "/media/" in n]
        embeddings = [n for n in names if "/embeddings/" in n]
        comments = [n for n in names if "comment" in n.lower() and n.endswith(".xml")]

        if media:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="office",
                    title=f"Embedded media files ({len(media)})",
                    detail=", ".join(media[:6]),
                )
            )
        if embeddings:
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="office",
                    title=f"Embedded objects ({len(embeddings)})",
                    detail=", ".join(embeddings[:6]),
                )
            )
        if comments:
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="office",
                    title=f"Comment XML files ({len(comments)})",
                    detail=", ".join(comments[:6]),
                )
            )

        if "xl/workbook.xml" in names:
            workbook_xml = zf.read("xl/workbook.xml").decode("utf-8", errors="ignore")
            if 'state="hidden"' in workbook_xml or 'state="veryHidden"' in workbook_xml:
                findings.append(
                    Finding(
                        severity=Severity.CRITICAL,
                        category="office",
                        title="Hidden Excel worksheet(s) detected",
                        detail="Found state='hidden' or state='veryHidden' in xl/workbook.xml.",
                    )
                )

    return findings


def analyze_document(data: bytes, format_name: str) -> list[Finding]:
    """Dispatch document inspection according to detected real format."""
    if format_name == "PDF":
        return analyze_pdf(data)
    if format_name in ("DOCX", "XLSX", "PPTX"):
        return analyze_office(data)
    return []

