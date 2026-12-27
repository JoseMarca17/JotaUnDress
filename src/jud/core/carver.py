"""Tail detection and validated signature carving into ./jud_out/."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

from jud.utils.io import ensure_output_dir

EMBEDDED_SIGNATURES: tuple[tuple[str, bytes, str], ...] = (
    ("PNG", b"\x89PNG\r\n\x1a\n", ".png"),
    ("JPEG", b"\xff\xd8\xff", ".jpg"),
    ("ZIP", b"PK\x03\x04", ".zip"),
    ("PDF", b"%PDF-", ".pdf"),
    ("GIF", b"GIF89a", ".gif"),
    ("GIF", b"GIF87a", ".gif"),
    ("7Z", b"7z\xbc\xaf\x27\x1c", ".7z"),
    ("RAR", b"Rar!\x1a\x07\x01\x00", ".rar"),
    ("GZIP", b"\x1f\x8b\x08", ".gz"),
)


@dataclass(slots=True)
class CarvedHit:
    """A validated embedded container or appended tail region."""

    kind: str
    offset: int
    length: int
    extension: str
    is_tail: bool
    note: str = ""


def _validate_candidate(data: bytes, offset: int, kind: str) -> bool:
    """Filter out random byte matches inside compressed blobs."""
    window = data[offset : offset + 64]
    if kind == "PNG":
        return len(window) >= 16 and window[12:16] == b"IHDR"
    if kind == "JPEG":
        return len(window) >= 4 and window[3] in (0xE0, 0xE1, 0xE2, 0xDB, 0xC0, 0xFE)
    if kind == "ZIP":
        if len(window) < 30:
            return False
        name_len = struct.unpack_from("<H", window, 26)[0]
        return 1 <= name_len <= 255
    if kind == "PDF":
        return len(window) >= 8 and window[5:7] in (b"1.", b"2.")
    if kind == "GIF":
        return len(window) >= 10
    return True


def find_tail_offset(data: bytes, format_name: str) -> int | None:
    """Return the first byte offset after a container's formal end marker."""
    if format_name == "PNG":
        marker = b"IEND\xaeB`\x82"
        idx = data.find(marker)
        if idx != -1:
            end = idx + len(marker)
            return end if end < len(data) else None
    elif format_name == "JPEG":
        idx = data.rfind(b"\xff\xd9")
        if idx != -1:
            end = idx + 2
            return end if end < len(data) else None
    elif format_name == "PDF":
        idx = data.rfind(b"%%EOF")
        if idx != -1:
            end = idx + len(b"%%EOF")
            while end < len(data) and data[end : end + 1] in (b"\r", b"\n", b" "):
                end += 1
            return end if end < len(data) else None
    elif format_name == "ZIP":
        eocd = data.rfind(b"PK\x05\x06")
        if eocd != -1 and eocd + 22 <= len(data):
            comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
            end = eocd + 22 + comment_len
            return end if end < len(data) else None
    return None


def scan_embedded(data: bytes, format_name: str = "UNKNOWN") -> list[CarvedHit]:
    """Locate appended tail bytes and structurally valid embedded signatures."""
    hits: list[CarvedHit] = []
    tail_offset = find_tail_offset(data, format_name)

    if tail_offset is not None:
        tail_bytes = data[tail_offset:]
        kind = "TAIL"
        ext = ".bin"
        for sig_kind, sig_bytes, sig_ext in EMBEDDED_SIGNATURES:
            if tail_bytes.startswith(sig_bytes):
                kind = sig_kind
                ext = sig_ext
                break
        hits.append(
            CarvedHit(
                kind=kind,
                offset=tail_offset,
                length=len(tail_bytes),
                extension=ext,
                is_tail=True,
                note=f"Appended after {format_name} end marker",
            )
        )

    # Scan for validated embedded headers beyond offset 0 (skip the host header).
    for sig_kind, sig_bytes, sig_ext in EMBEDDED_SIGNATURES:
        pos = 1
        while len(hits) < 25:
            idx = data.find(sig_bytes, pos)
            if idx == -1:
                break
            pos = idx + len(sig_bytes)
            if tail_offset is not None and idx == tail_offset:
                continue
            if _validate_candidate(data, idx, sig_kind):
                hits.append(
                    CarvedHit(
                        kind=sig_kind,
                        offset=idx,
                        length=len(data) - idx,
                        extension=sig_ext,
                        is_tail=False,
                        note="Validated embedded signature",
                    )
                )

    hits.sort(key=lambda item: (not item.is_tail, item.offset))
    return hits


def extract_hits(data: bytes, hits: list[CarvedHit], output_dir: str | Path = "jud_out") -> list[Path]:
    """Write carved hits to output_dir, deduplicating identical payloads by SHA-256."""
    out_dir = ensure_output_dir(output_dir)
    written: list[Path] = []
    seen_hashes: set[str] = set()

    for hit in hits:
        payload = data[hit.offset : hit.offset + hit.length]
        digest = hashlib.sha256(payload).hexdigest()
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)

        tag = "tail" if hit.is_tail else "carve"
        filename = f"{tag}_{hit.kind.lower()}_0x{hit.offset:x}{hit.extension}"
        dest = out_dir / filename
        dest.write_bytes(payload)
        written.append(dest)

    return written

