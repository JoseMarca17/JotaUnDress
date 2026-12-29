"""Real file-type detection via magic bytes, mismatch checks, and block entropy."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import math
from pathlib import Path

from jud.models import EntropyProfile, EntropyRegion, FileFamily, FileIdentity

# Threshold above which a block is considered likely compressed or encrypted.
HIGH_ENTROPY_THRESHOLD = 7.7


@dataclass(frozen=True, slots=True)
class MagicSignature:
    """Binary header signature mapped to a format name and family."""

    format_name: str
    family: FileFamily
    prefix: bytes
    extensions: tuple[str, ...]
    offset: int = 0
    secondary_marker: tuple[int, bytes] | None = None


MAGIC_SIGNATURES: tuple[MagicSignature, ...] = (
    # Images
    MagicSignature("PNG", FileFamily.IMAGE, b"\x89PNG\r\n\x1a\n", (".png",)),
    MagicSignature("JPEG", FileFamily.IMAGE, b"\xff\xd8\xff", (".jpg", ".jpeg")),
    MagicSignature("GIF", FileFamily.IMAGE, b"GIF87a", (".gif",)),
    MagicSignature("GIF", FileFamily.IMAGE, b"GIF89a", (".gif",)),
    MagicSignature("BMP", FileFamily.IMAGE, b"BM", (".bmp",)),
    MagicSignature(
        "WEBP",
        FileFamily.IMAGE,
        b"RIFF",
        (".webp",),
        secondary_marker=(8, b"WEBP"),
    ),
    MagicSignature("TIFF", FileFamily.IMAGE, b"II*\x00", (".tif", ".tiff")),
    MagicSignature("TIFF", FileFamily.IMAGE, b"MM\x00*", (".tif", ".tiff")),
    # Audio
    MagicSignature(
        "WAV",
        FileFamily.AUDIO,
        b"RIFF",
        (".wav",),
        secondary_marker=(8, b"WAVE"),
    ),
    MagicSignature("FLAC", FileFamily.AUDIO, b"fLaC", (".flac",)),
    MagicSignature("OGG", FileFamily.AUDIO, b"OggS", (".ogg", ".oga")),
    MagicSignature("MP3", FileFamily.AUDIO, b"ID3", (".mp3",)),
    MagicSignature("MP3", FileFamily.AUDIO, b"\xff\xfb", (".mp3",)),
    MagicSignature("MP3", FileFamily.AUDIO, b"\xff\xf3", (".mp3",)),
    # Documents
    MagicSignature("PDF", FileFamily.DOCUMENT, b"%PDF-", (".pdf",)),
    # Archives (Office files also start with PK\x03\x04 and are refined below)
    MagicSignature("ZIP", FileFamily.ARCHIVE, b"PK\x03\x04", (".zip", ".docx", ".xlsx", ".pptx", ".jar")),
    MagicSignature("ZIP", FileFamily.ARCHIVE, b"PK\x05\x06", (".zip",)),
    MagicSignature("RAR", FileFamily.ARCHIVE, b"Rar!\x1a\x07\x01\x00", (".rar",)),
    MagicSignature("RAR", FileFamily.ARCHIVE, b"Rar!\x1a\x07\x00", (".rar",)),
    MagicSignature("7Z", FileFamily.ARCHIVE, b"7z\xbc\xaf\x27\x1c", (".7z",)),
    MagicSignature("GZIP", FileFamily.ARCHIVE, b"\x1f\x8b\x08", (".gz", ".tgz")),
    MagicSignature("TAR", FileFamily.ARCHIVE, b"ustar", (".tar",), offset=257),
)


def _matches_signature(data: bytes, sig: MagicSignature) -> bool:
    """Return True if data satisfies the signature prefix and optional marker."""
    end = sig.offset + len(sig.prefix)
    if len(data) < end:
        return False
    if data[sig.offset : end] != sig.prefix:
        return False
    if sig.secondary_marker is not None:
        m_offset, m_bytes = sig.secondary_marker
        m_end = m_offset + len(m_bytes)
        if len(data) < m_end or data[m_offset:m_end] != m_bytes:
            return False
    return True


def _looks_like_text(sample: bytes) -> bool:
    """Heuristic check for mostly printable UTF-8/ASCII text samples."""
    if not sample or b"\x00" in sample:
        return False
    try:
        decoded = sample.decode("utf-8", errors="ignore")
    except UnicodeDecodeError:
        return False
    if not decoded:
        return False
    printable = sum(1 for ch in decoded if ch in "\t\n\r" or ch.isprintable())
    return (printable / len(decoded)) >= 0.85


def _detect_polyglot_hints(data: bytes, primary_format: str) -> list[str]:
    """Spot simple signs of another container living at the header or start."""
    hints: list[str] = []
    if primary_format == "GIF" and b"/*" in data[:256]:
        hints.append("Possible GIF/JS polyglot marker near header")
    if primary_format in ("PNG", "JPEG", "GIF") and b"PK\x03\x04" in data[:65536]:
        hints.append("ZIP local header found within first 64 KB")
    if primary_format in ("PNG", "JPEG") and b"%PDF-" in data[:1024]:
        hints.append("PDF header found within first 1 KB")
    return hints


def detect_identity(data: bytes, file_name: str) -> FileIdentity:
    """Identify the real file type by magic bytes and flag extension mismatches."""
    actual_ext = Path(file_name).suffix.lower()
    magic_hex = data[:8].hex(" ").upper()

    for sig in MAGIC_SIGNATURES:
        if _matches_signature(data, sig):
            # Classify OOXML extensions under DOCUMENT instead of ARCHIVE.
            family = sig.family
            format_name = sig.format_name
            if format_name == "ZIP" and actual_ext in (".docx", ".xlsx", ".pptx"):
                family = FileFamily.DOCUMENT
                format_name = actual_ext.lstrip(".").upper()

            is_mismatch = bool(actual_ext) and actual_ext not in sig.extensions
            return FileIdentity(
                format_name=format_name,
                family=family,
                expected_extensions=sig.extensions,
                actual_extension=actual_ext,
                magic_hex=magic_hex,
                is_mismatch=is_mismatch,
                polyglot_hints=_detect_polyglot_hints(data, format_name),
            )

    if _looks_like_text(data[:4096]):
        return FileIdentity(
            format_name="TEXT",
            family=FileFamily.TEXT,
            expected_extensions=(".txt", ".md", ".csv", ".json", ".xml", ".log"),
            actual_extension=actual_ext,
            magic_hex=magic_hex,
            is_mismatch=False,
        )

    return FileIdentity(
        format_name="UNKNOWN",
        family=FileFamily.UNKNOWN,
        expected_extensions=(),
        actual_extension=actual_ext,
        magic_hex=magic_hex,
        is_mismatch=False,
    )


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return entropy


def analyze_entropy(data: bytes, block_size: int = 4096, max_spark_blocks: int = 32) -> EntropyProfile:
    """Compute global entropy and locate high-entropy byte regions."""
    global_ent = shannon_entropy(data)
    if not data:
        return EntropyProfile(global_entropy=0.0, block_size=block_size)

    raw_values: list[float] = []
    high_regions: list[EntropyRegion] = []

    current_start: int | None = None
    current_sum = 0.0
    current_count = 0

    for offset in range(0, len(data), block_size):
        chunk = data[offset : offset + block_size]
        ent = shannon_entropy(chunk)
        raw_values.append(ent)

        if ent >= HIGH_ENTROPY_THRESHOLD:
            if current_start is None:
                current_start = offset
                current_sum = ent
                current_count = 1
            else:
                current_sum += ent
                current_count += 1
        elif current_start is not None:
            high_regions.append(
                EntropyRegion(
                    offset=current_start,
                    length=offset - current_start,
                    entropy=current_sum / current_count,
                )
            )
            current_start = None
            current_sum = 0.0
            current_count = 0

    if current_start is not None:
        high_regions.append(
            EntropyRegion(
                offset=current_start,
                length=len(data) - current_start,
                entropy=current_sum / current_count,
            )
        )

    # Downsample block values for a compact ASCII sparkline in the CLI summary.
    if len(raw_values) <= max_spark_blocks:
        spark_values = raw_values
    else:
        step = len(raw_values) / max_spark_blocks
        spark_values = []
        for idx in range(max_spark_blocks):
            start = int(idx * step)
            end = max(start + 1, int((idx + 1) * step))
            bucket = raw_values[start:end]
            spark_values.append(sum(bucket) / len(bucket))

    return EntropyProfile(
        global_entropy=global_ent,
        block_size=block_size,
        block_values=spark_values,
        high_regions=high_regions,
    )

