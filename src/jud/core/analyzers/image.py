"""Image structure analyzer for PNG, JPEG, BMP, and GIF files."""

from __future__ import annotations

import struct
import zlib

from jud.models import Finding, Severity

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_NAMES = {
    0xE0: "APP0",
    0xE1: "APP1 (EXIF/XMP)",
    0xE2: "APP2",
    0xED: "APP13 (IPTC)",
    0xFE: "COM (Comment)",
}


def bruteforce_png_dimensions(
    ihdr_data: bytes,
    expected_crc: int,
    max_dim: int = 4096,
) -> tuple[int, int] | None:
    """Brute-force width and height for a tampered PNG IHDR chunk using its CRC."""
    if len(ihdr_data) != 13:
        return None
    suffix = ihdr_data[8:]
    for width in range(1, max_dim + 1):
        w_bytes = struct.pack(">I", width)
        for height in range(1, max_dim + 1):
            candidate = b"IHDR" + w_bytes + struct.pack(">I", height) + suffix
            if (zlib.crc32(candidate) & 0xFFFFFFFF) == expected_crc:
                return width, height
    return None


def analyze_png(data: bytes) -> list[Finding]:
    """Inspect PNG chunks, IHDR CRC, text chunks (including zTXt), and trailing data."""
    findings: list[Finding] = []
    if not data.startswith(PNG_SIGNATURE):
        return findings

    offset = len(PNG_SIGNATURE)
    ihdr_info: tuple[bytes, int] | None = None
    saw_iend = False

    while offset + 8 <= len(data):
        length = struct.unpack_from(">I", data, offset)[0]
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data_start = offset + 8
        chunk_data_end = chunk_data_start + length
        crc_end = chunk_data_end + 4

        if crc_end > len(data):
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="png",
                    title="Truncated PNG chunk",
                    detail=f"Chunk {chunk_type!r} at offset 0x{offset:X} exceeds file length.",
                    offset=offset,
                )
            )
            break

        chunk_data = data[chunk_data_start:chunk_data_end]
        stored_crc = struct.unpack_from(">I", data, chunk_data_end)[0]
        computed_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF

        if stored_crc != computed_crc:
            findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    category="png",
                    title=f"Bad CRC in chunk {chunk_type.decode('ascii', errors='replace')}",
                    detail=(
                        f"Offset 0x{offset:X}: stored 0x{stored_crc:08X} "
                        f"!= computed 0x{computed_crc:08X}."
                    ),
                    offset=offset,
                    suggested_action="fix_ihdr" if chunk_type == b"IHDR" else None,
                )
            )
            if chunk_type == b"IHDR":
                ihdr_info = (chunk_data, stored_crc)

        if chunk_type == b"tEXt" and b"\x00" in chunk_data:
            key, val = chunk_data.split(b"\x00", 1)
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="png",
                    title=f"tEXt chunk: {key.decode('latin-1', errors='replace')}",
                    detail=val.decode("latin-1", errors="replace")[:160],
                    offset=offset,
                )
            )
        elif chunk_type == b"zTXt" and b"\x00" in chunk_data:
            key, rest = chunk_data.split(b"\x00", 1)
            if len(rest) >= 1:
                try:
                    decoded = zlib.decompress(rest[1:]).decode("utf-8", errors="replace")
                except zlib.error:
                    decoded = "(failed to decompress zTXt payload)"
                findings.append(
                    Finding(
                        severity=Severity.WARNING,
                        category="png",
                        title=f"Compressed zTXt chunk: {key.decode('latin-1', errors='replace')}",
                        detail=decoded[:160],
                        offset=offset,
                    )
                )

        if chunk_type == b"IEND":
            saw_iend = True
            offset = crc_end
            break

        offset = crc_end

    if saw_iend and offset < len(data):
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="png",
                title="Appended data after IEND",
                detail=f"{len(data) - offset} hidden bytes found starting at offset 0x{offset:X}.",
                offset=offset,
                length=len(data) - offset,
                suggested_action="carve",
            )
        )

    if ihdr_info is not None:
        raw_ihdr, expected_crc = ihdr_info
        width, height = struct.unpack_from(">II", raw_ihdr, 0)
        findings.append(
            Finding(
                severity=Severity.INFO,
                category="png",
                title="IHDR dimensions declared",
                detail=f"Current header says {width}x{height} (CRC mismatch suggests tampering; expected 0x{expected_crc:08X}).",
                suggested_action="fix_ihdr",
            )
        )

    return findings


def analyze_jpeg(data: bytes) -> list[Finding]:
    """Inspect JPEG markers (APP*, COM) and check for bytes after FF D9."""
    findings: list[Finding] = []
    if not data.startswith(b"\xff\xd8"):
        return findings

    offset = 2
    while offset + 4 <= len(data):
        if data[offset] != 0xFF:
            break
        marker = data[offset + 1]
        if marker == 0xD9:  # EOI
            end = offset + 2
            if end < len(data):
                findings.append(
                    Finding(
                        severity=Severity.CRITICAL,
                        category="jpeg",
                        title="Appended data after FF D9 (EOI)",
                        detail=f"{len(data) - end} bytes found after end of image at offset 0x{end:X}.",
                        offset=end,
                        length=len(data) - end,
                        suggested_action="carve",
                    )
                )
            break
        if marker == 0xDA:  # Start of Scan; compressed image data follows
            eoi = data.rfind(b"\xff\xd9")
            if eoi != -1 and eoi + 2 < len(data):
                findings.append(
                    Finding(
                        severity=Severity.CRITICAL,
                        category="jpeg",
                        title="Appended data after FF D9 (EOI)",
                        detail=f"{len(data) - (eoi + 2)} bytes found after end of image at offset 0x{eoi + 2:X}.",
                        offset=eoi + 2,
                        length=len(data) - (eoi + 2),
                        suggested_action="carve",
                    )
                )
            break

        seg_len = struct.unpack_from(">H", data, offset + 2)[0]
        if seg_len < 2 or offset + 2 + seg_len > len(data):
            break

        if marker == 0xFE:
            comment = data[offset + 4 : offset + 2 + seg_len].decode("utf-8", errors="replace")
            findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="jpeg",
                    title="JPEG comment (COM marker)",
                    detail=comment[:160],
                    offset=offset,
                    length=seg_len,
                )
            )
        elif marker in range(0xE2, 0xF0) and marker != 0xED:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="jpeg",
                    title=f"Uncommon marker APP{marker - 0xE0}",
                    detail=f"{seg_len} bytes at offset 0x{offset:X}.",
                    offset=offset,
                    length=seg_len,
                )
            )
        elif marker == 0xE1:
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="jpeg",
                    title=JPEG_NAMES[0xE1],
                    detail=f"Metadata block of {seg_len} bytes at offset 0x{offset:X}.",
                    offset=offset,
                    length=seg_len,
                )
            )

        offset += 2 + seg_len

    return findings


def analyze_bmp(data: bytes) -> list[Finding]:
    """Check BMP pixel data offset gaps and declared file size vs actual size."""
    findings: list[Finding] = []
    if len(data) < 54 or not data.startswith(b"BM"):
        return findings

    declared_size = struct.unpack_from("<I", data, 2)[0]
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    dib_size = struct.unpack_from("<I", data, 14)[0]

    header_end = 14 + dib_size
    if pixel_offset > header_end:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                category="bmp",
                title="Gap between BMP header and pixel array",
                detail=f"{pixel_offset - header_end} unused bytes between 0x{header_end:X} and 0x{pixel_offset:X}.",
                offset=header_end,
                length=pixel_offset - header_end,
            )
        )

    if len(data) > declared_size:
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="bmp",
                title="Extra bytes beyond declared BMP size",
                detail=f"Header says {declared_size} bytes, actual file has {len(data)} bytes.",
                offset=declared_size,
                length=len(data) - declared_size,
                suggested_action="carve",
            )
        )

    return findings


def analyze_gif(data: bytes) -> list[Finding]:
    """Count GIF image descriptors and collect Graphic Control Extension delays."""
    findings: list[Finding] = []
    if not data.startswith((b"GIF87a", b"GIF89a")):
        return findings

    delays: list[int] = []
    pos = 0
    while True:
        idx = data.find(b"\x21\xf9\x04", pos)
        if idx == -1 or idx + 8 > len(data):
            break
        delays.append(struct.unpack_from("<H", data, idx + 4)[0])
        pos = idx + 8

    frame_count = data.count(b"\x2c")
    if len(delays) > 1:
        unique_delays = set(delays)
        severity = Severity.WARNING if len(unique_delays) > 1 else Severity.INFO
        findings.append(
            Finding(
                severity=severity,
                category="gif",
                title=f"Animated GIF: {len(delays)} timed frame(s) ({frame_count} image markers)",
                detail=f"Frame delays (1/100s sample): {delays[:16]}",
            )
        )

    return findings


def analyze_image(data: bytes, format_name: str) -> list[Finding]:
    """Dispatch image analysis according to the detected real format."""
    if format_name == "PNG":
        return analyze_png(data)
    if format_name == "JPEG":
        return analyze_jpeg(data)
    if format_name == "BMP":
        return analyze_bmp(data)
    if format_name == "GIF":
        return analyze_gif(data)
    return []

