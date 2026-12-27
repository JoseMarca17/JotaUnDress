"""Unit tests for v0.3 archive (ZIP) and document (PDF / OOXML) analyzers."""

import io
import struct
import zipfile
import zlib

from jud.core.analyzers.archive import analyze_zip, repair_zip_pseudo_encryption
from jud.core.analyzers.document import analyze_office, analyze_pdf


def test_zip_comment_and_pseudo_encryption_repair() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.comment = b"hint: check headers"
        zf.writestr("secret.txt", b"CTF{pseudo_fixed}")

    raw = bytearray(buf.getvalue())
    # Flip encryption bit ONLY in the central directory header to simulate pseudo-encryption.
    cd_idx = raw.find(b"PK\x01\x02")
    assert cd_idx != -1
    flags = struct.unpack_from("<H", raw, cd_idx + 8)[0]
    struct.pack_into("<H", raw, cd_idx + 8, flags | 0x0001)

    findings = analyze_zip(bytes(raw))
    titles = [f.title for f in findings]
    assert any("comment" in t.lower() for t in titles)
    assert any("pseudo-encryption" in t.lower() for t in titles)

    repaired = repair_zip_pseudo_encryption(bytes(raw))
    with zipfile.ZipFile(io.BytesIO(repaired), "r") as zf:
        assert zf.read("secret.txt") == b"CTF{pseudo_fixed}"


def test_pdf_analyzer_detects_eof_js_and_invisible_stream() -> None:
    stream = zlib.compress(b"BT 3 Tr (hidden) Tj ET")
    pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj << /OpenAction 2 0 R /JS (app.alert(1)) >> endobj\n"
        b"stream\n" + stream + b"\nendstream\n"
        b"%%EOF\n"
        b"%%EOF\n"
    )
    findings = analyze_pdf(pdf)
    titles = [f.title for f in findings]
    assert any("Multiple %%EOF" in t for t in titles)
    assert any("/JS" in t for t in titles)
    assert any("Invisible text inside FlateDecode" in t for t in titles)


def test_office_analyzer_detects_media_comments_and_hidden_sheet() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/media/image1.png", b"fake")
        zf.writestr("word/comments.xml", b"<comments/>")
        zf.writestr("xl/workbook.xml", b'<sheet name="flag" state="veryHidden"/>')

    findings = analyze_office(buf.getvalue())
    titles = [f.title for f in findings]
    assert any("media" in t.lower() for t in titles)
    assert any("comment" in t.lower() for t in titles)
    assert any("Hidden Excel" in t for t in titles)

