"""Pure-Python LSB/MSB bitstream extractor and basic PoV chi-square estimator."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

CHANNEL_INDEX = {"R": 0, "G": 1, "B": 2, "A": 3}


@dataclass(slots=True)
class LSBResult:
    """Extracted bitstream preview and metadata."""

    order: str
    bit_index: int
    bit_order: str
    data: bytes
    printable_ratio: float


def extract_lsb_bytes(
    pixels: Sequence[Sequence[int]],
    channel_order: str = "RGB",
    bit_index: int = 0,
    bit_order: str = "MSB",
    max_bytes: int = 4096,
) -> LSBResult:
    """Extract bits from flattened pixel tuples (e.g. from Pillow's list(img.getdata()))."""
    indices = [CHANNEL_INDEX[ch] for ch in channel_order.upper() if ch in CHANNEL_INDEX]
    if not indices:
        raise ValueError(f"Invalid channel order: {channel_order!r}")

    max_bits = max_bytes * 8
    bits: list[int] = []

    for pixel in pixels:
        for ch_idx in indices:
            if ch_idx >= len(pixel):
                continue
            bits.append((pixel[ch_idx] >> bit_index) & 1)
            if len(bits) >= max_bits:
                break
        if len(bits) >= max_bits:
            break

    out = bytearray()
    for pos in range(0, len(bits) - 7, 8):
        byte = 0
        chunk = bits[pos : pos + 8]
        if bit_order.upper() == "MSB":
            for bit in chunk:
                byte = (byte << 1) | bit
        else:
            for idx, bit in enumerate(chunk):
                byte |= bit << idx
        out.append(byte)

    raw = bytes(out)
    printable = sum(1 for b in raw if b in (9, 10, 13) or 32 <= b <= 126)
    ratio = (printable / len(raw)) if raw else 0.0
    return LSBResult(
        order=channel_order.upper(),
        bit_index=bit_index,
        bit_order=bit_order.upper(),
        data=raw,
        printable_ratio=ratio,
    )


def pair_of_values_score(channel_values: Sequence[int]) -> float:
    """Compute a normalized chi-square suspicion score (0.0 clean -> 1.0 suspicious).

    LSB embedding tends to equalize adjacent even/odd histogram pairs (2k, 2k+1).
    """
    if len(channel_values) < 256:
        return 0.0

    counts = Counter(channel_values)
    chi_sq = 0.0
    used_pairs = 0

    for value in range(0, 256, 2):
        even_count = counts.get(value, 0)
        odd_count = counts.get(value + 1, 0)
        expected = (even_count + odd_count) / 2.0
        if expected >= 5.0:
            chi_sq += ((even_count - expected) ** 2 + (odd_count - expected) ** 2) / expected
            used_pairs += 1

    if used_pairs == 0:
        return 0.0

    # Lower average deviation per pair suggests heavily equalized LSB pairs.
    avg_stat = chi_sq / used_pairs
    return max(0.0, min(1.0, 1.0 - (avg_stat / 10.0)))

