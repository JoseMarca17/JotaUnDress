"""Unit tests for v0.1 modules: strings_scan, carver, and image analyzer."""

import struct
import zlib

from jud.core.analyzers.image import (
    analyze_bmp,
    analyze_gif,
    analyze_jpeg,
    analyze_png,
    bruteforce_png_dimensions,
)
from jud.core.carver import find_tail_offset, scan_embedded
from jud.core.strings_scan import scan_strings


def _make_png_chunk(chunk_type: bytes, data: bytes, crc_override: int | None = None) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF if crc_override is None else crc_override
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def test_strings_scan_finds_flags_and_zero_width() -> None:
    payload = b"noise CTF{gothic_rock_1337} https://example.com " + "hi\u200b\u200c".encode("utf-8")
    res = scan_strings(payload)
    assert any("CTF{gothic_rock_1337}" in h.value for h in res.flags)
    assert len(res.urls) == 1
    assert res.zero_width_count == 2


def test_png_analyzer_detects_ztxt_and_tail() -> None:
    ihdr_data = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    ztxt_payload = b"secret\x00\x00" + zlib.compress(b"hidden_note_42")
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _make_png_chunk(b"IHDR", ihdr_data)
        + _make_png_chunk(b"zTXt", ztxt_payload)
        + _make_png_chunk(b"IEND", b"")
        + b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 30
    )

    findings = analyze_png(png)
    titles = [f.title for f in findings]
    assert any("zTXt" in t for t in titles)
    assert any("IEND" in t for t in titles)

    tail = find_tail_offset(png, "PNG")
    assert tail is not None
    hits = scan_embedded(png, "PNG")
    assert any(h.is_tail and h.kind == "ZIP" for h in hits)


def test_png_ihdr_bruteforce_recovers_dimensions() -> None:
    true_ihdr = struct.pack(">IIBBBBB", 16, 12, 8, 2, 0, 0, 0)
    true_crc = zlib.crc32(b"IHDR" + true_ihdr) & 0xFFFFFFFF
    tampered_ihdr = struct.pack(">IIBBBBB", 16, 4, 8, 2, 0, 0, 0)

    recovered = bruteforce_png_dimensions(tampered_ihdr, true_crc, max_dim=32)
    assert recovered == (16, 12)


def test_jpeg_analyzer_finds_comment_and_tail() -> None:
    comment = b"hello_ctf"
    com_seg = b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment
    jpeg = b"\xff\xd8" + com_seg + b"\xff\xd9" + b"TRAILING"
    findings = analyze_jpeg(jpeg)
    assert any("COM" in f.title for f in findings)
    assert any("FF D9" in f.title for f in findings)


def test_bmp_and_gif_analyzers() -> None:
    bmp = bytearray(54 + 10)
    bmp[0:2] = b"BM"
    struct.pack_into("<I", bmp, 2, 54)
    struct.pack_into("<I", bmp, 10, 58)
    struct.pack_into("<I", bmp, 14, 40)
    bmp_findings = analyze_bmp(bytes(bmp))
    assert any("Gap" in f.title for f in bmp_findings)
    assert any("declared BMP size" in f.title for f in bmp_findings)

    gif = (
        b"GIF89a"
        + b"\x21\xf9\x04\x00\x05\x00\x00\x00\x2c"
        + b"\x21\xf9\x04\x00\x10\x00\x00\x00\x2c"
    )
    gif_findings = analyze_gif(gif)
    assert any("Animated GIF" in f.title for f in gif_findings)

