"""Unit tests for v0.4 audio analyzer (WAV tail/LSB/DTMF) and external tool runner."""

import io
import math
import struct
import wave

from jud.core.analyzers.audio import analyze_wav, detect_dtmf_tones, extract_wav_lsb
from jud.core.runners import available_tools, run_external_tool


def _build_pcm_wav(samples: list[int], sample_rate: int = 8000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(struct.pack("<" + "h" * len(samples), *samples))
    return buf.getvalue()


def test_wav_analyzer_and_lsb_extraction() -> None:
    secret = b"HI"
    bits = [(byte >> shift) & 1 for byte in secret for shift in range(7, -1, -1)]
    samples = [1000 + bit if bit else 1000 for bit in bits]
    wav = _build_pcm_wav(samples)

    assert extract_wav_lsb(wav, max_bytes=2) == secret

    with_tail = wav + b"EXTRA_DATA"
    findings = analyze_wav(with_tail)
    assert any("RIFF size" in f.title for f in findings)


def test_dtmf_detector_recognizes_digit_5() -> None:
    # Digit '5' = 770 Hz + 1336 Hz
    rate = 8000
    n = 800  # 100 ms
    samples = [
        int(12000 * (math.sin(2 * math.pi * 770 * i / rate) + math.sin(2 * math.pi * 1336 * i / rate)))
        for i in range(n)
    ]
    wav = _build_pcm_wav(samples, sample_rate=rate)
    assert "5" in detect_dtmf_tones(wav, window_ms=50)


def test_external_tool_runner_handles_missing_cleanly() -> None:
    tools = available_tools()
    assert "exiftool" in tools
    assert "zsteg" in tools
    res = run_external_tool("zsteg", ["dummy.png"])
    assert res.tool == "zsteg"
    assert isinstance(res.available, bool)

