"""Unit tests for v0.2 LSB extraction and PoV chi-square estimator."""

from jud.core.lsb import extract_lsb_bytes, pair_of_values_score


def test_extract_lsb_recovers_hidden_ascii() -> None:
    secret = b"JUD!"
    bits = []
    for byte in secret:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)

    pixels = []
    idx = 0
    while idx < len(bits):
        r = bits[idx] if idx < len(bits) else 0
        g = bits[idx + 1] if idx + 1 < len(bits) else 0
        b = bits[idx + 2] if idx + 2 < len(bits) else 0
        pixels.append((r, g, b))
        idx += 3

    res = extract_lsb_bytes(pixels, channel_order="RGB", bit_index=0, bit_order="MSB", max_bytes=4)
    assert res.data[:4] == secret
    assert res.printable_ratio == 1.0


def test_pair_of_values_score_detects_equalized_pairs() -> None:
    # Heavily equalized pairs (2k, 2k+1) resemble random LSB replacement.
    equalized = [val for pair in range(0, 256, 2) for val in (pair, pair + 1) * 10]
    skewed = [pair for pair in range(0, 256, 2) for _ in range(20)]

    assert pair_of_values_score(equalized) > 0.85
    assert pair_of_values_score(skewed) < 0.2

