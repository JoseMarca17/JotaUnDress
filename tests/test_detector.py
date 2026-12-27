"""Unit tests for real magic-byte detection and block entropy analysis."""

from jud.core.detector import analyze_entropy, detect_identity, shannon_entropy
from jud.models import FileFamily


def test_detect_png_match() -> None:
    sample = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    ident = detect_identity(sample, "challenge.png")
    assert ident.format_name == "PNG"
    assert ident.family == FileFamily.IMAGE
    assert ident.is_mismatch is False


def test_detect_zip_disguised_as_png() -> None:
    sample = b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 16
    ident = detect_identity(sample, "flag.png")
    assert ident.format_name == "ZIP"
    assert ident.family == FileFamily.ARCHIVE
    assert ident.is_mismatch is True


def test_detect_docx_classified_as_document() -> None:
    sample = b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 16
    ident = detect_identity(sample, "notes.docx")
    assert ident.format_name == "DOCX"
    assert ident.family == FileFamily.DOCUMENT
    assert ident.is_mismatch is False


def test_detect_webp_vs_wav_riff_header() -> None:
    webp = b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 8
    wav = b"RIFF\x10\x00\x00\x00WAVE" + b"\x00" * 8
    assert detect_identity(webp, "pic.webp").format_name == "WEBP"
    assert detect_identity(wav, "sound.wav").format_name == "WAV"
    assert detect_identity(wav, "sound.wav").family == FileFamily.AUDIO


def test_detect_plain_text() -> None:
    sample = b"hello world\nthis is a clean text file\n"
    ident = detect_identity(sample, "readme.txt")
    assert ident.format_name == "TEXT"
    assert ident.family == FileFamily.TEXT


def test_shannon_entropy_bounds() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 1024) == 0.0
    high = shannon_entropy(bytes(range(256)) * 4)
    assert high > 7.99


def test_block_entropy_finds_high_region() -> None:
    low_block = b"A" * 4096
    high_block = bytes(range(256)) * 16
    profile = analyze_entropy(low_block + high_block + low_block, block_size=4096)
    assert len(profile.high_regions) == 1
    assert profile.high_regions[0].offset == 4096
    assert profile.high_regions[0].length == 4096

