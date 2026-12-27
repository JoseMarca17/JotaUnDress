"""Audio analyzer for WAV chunks/LSB, DTMF Goertzel detection, and spectrograms."""

from __future__ import annotations

import io
import math
from pathlib import Path
import struct
import wave

from jud.models import Finding, Severity
from jud.utils.io import ensure_output_dir

DTMF_LOW = (697, 770, 852, 941)
DTMF_HIGH = (1209, 1336, 1477, 1633)
DTMF_GRID = (
    ("1", "2", "3", "A"),
    ("4", "5", "6", "B"),
    ("7", "8", "9", "C"),
    ("*", "0", "#", "D"),
)


def extract_wav_lsb(data: bytes, max_bytes: int = 2048) -> bytes:
    """Extract least-significant bits from 8-bit or 16-bit PCM WAV samples."""
    with wave.open(io.BytesIO(data), "rb") as wav_file:
        sample_width = wav_file.getsampwidth()
        frames = wav_file.readframes(wav_file.getnframes())

    if sample_width == 1:
        samples = list(frames)
    elif sample_width == 2:
        count = len(frames) // 2
        samples = [struct.unpack_from("<h", frames, i * 2)[0] for i in range(count)]
    else:
        return b""

    max_bits = max_bytes * 8
    bits = [sample & 1 for sample in samples[:max_bits]]

    out = bytearray()
    for pos in range(0, len(bits) - 7, 8):
        byte = 0
        for bit in bits[pos : pos + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def _goertzel_power(samples: list[float], sample_rate: int, target_freq: float) -> float:
    """Return relative signal power at target_freq using the Goertzel algorithm."""
    n = len(samples)
    if n == 0:
        return 0.0
    k = int(0.5 + (n * target_freq) / sample_rate)
    omega = (2.0 * math.pi * k) / n
    coeff = 2.0 * math.cos(omega)

    q1 = 0.0
    q2 = 0.0
    for sample in samples:
        q0 = coeff * q1 - q2 + sample
        q2 = q1
        q1 = q0
    return q1 * q1 + q2 * q2 - coeff * q1 * q2


def detect_dtmf_tones(data: bytes, window_ms: int = 50) -> str:
    """Detect sequential DTMF digits in a mono/stereo PCM WAV byte payload."""
    with wave.open(io.BytesIO(data), "rb") as wav_file:
        sample_rate = wav_file.getframerate()
        channels = wav_file.getnchannels()
        sample_width = wav_file.getsampwidth()
        frames = wav_file.readframes(wav_file.getnframes())

    if sample_width != 2:
        return ""

    total_samples = len(frames) // (2 * channels)
    mono = [
        float(struct.unpack_from("<h", frames, i * 2 * channels)[0])
        for i in range(total_samples)
    ]

    window_size = max(128, int(sample_rate * (window_ms / 1000.0)))
    digits: list[str] = []
    last_digit: str | None = None

    for start in range(0, len(mono) - window_size + 1, window_size):
        chunk = mono[start : start + window_size]
        energy = sum(s * s for s in chunk) / window_size
        if energy < 1e5:
            last_digit = None
            continue

        low_powers = [_goertzel_power(chunk, sample_rate, f) for f in DTMF_LOW]
        high_powers = [_goertzel_power(chunk, sample_rate, f) for f in DTMF_HIGH]
        low_idx = max(range(4), key=lambda i: low_powers[i])
        high_idx = max(range(4), key=lambda i: high_powers[i])

        digit = DTMF_GRID[low_idx][high_idx]
        if digit != last_digit:
            digits.append(digit)
            last_digit = digit

    return "".join(digits)


def save_spectrogram(
    audio_path: str | Path,
    output_dir: str | Path = "jud_out",
    nfft: int = 1024,
) -> Path:
    """Generate and save a log-scale spectrogram PNG for a WAV file (requires [audio])."""
    try:
        import matplotlib.pyplot as plt
        import numpy as np
        from scipy.io import wavfile
    except ImportError as exc:
        raise RuntimeError(
            "Spectrogram generation requires the optional audio extra. "
            'Install with: pip install -e ".[audio]"'
        ) from exc

    sample_rate, samples = wavfile.read(str(audio_path))
    if getattr(samples, "ndim", 1) > 1:
        samples = samples.mean(axis=1)

    out_dir = ensure_output_dir(output_dir)
    dest = out_dir / f"{Path(audio_path).stem}_spectrogram.png"

    fig, ax = plt.subplots(figsize=(10, 4), facecolor="#09090b")
    ax.set_facecolor("#09090b")
    ax.specgram(np.asarray(samples, dtype=np.float32), NFFT=nfft, Fs=sample_rate, cmap="magma")
    ax.set_title(f"JotaUndress Spectrogram :: {Path(audio_path).name}", color="#e4e4e7")
    ax.set_xlabel("Time (s)", color="#a1a1aa")
    ax.set_ylabel("Frequency (Hz)", color="#a1a1aa")
    ax.tick_params(colors="#a1a1aa")
    fig.tight_layout()
    fig.savefig(dest, dpi=150, facecolor="#09090b")
    plt.close(fig)
    return dest


def analyze_wav(data: bytes) -> list[Finding]:
    """Inspect WAV RIFF declared length, trailing bytes, channels, and sample width."""
    findings: list[Finding] = []
    if len(data) < 44 or not data.startswith(b"RIFF") or data[8:12] != b"WAVE":
        return findings

    declared_total = struct.unpack_from("<I", data, 4)[0] + 8
    if len(data) > declared_total:
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="wav",
                title="Appended data beyond WAV RIFF size",
                detail=f"{len(data) - declared_total} extra bytes starting at offset 0x{declared_total:X}.",
                offset=declared_total,
                length=len(data) - declared_total,
                suggested_action="carve",
            )
        )

    try:
        with wave.open(io.BytesIO(data), "rb") as wav_file:
            channels = wav_file.getnchannels()
            rate = wav_file.getframerate()
            width = wav_file.getsampwidth() * 8
            findings.append(
                Finding(
                    severity=Severity.INFO,
                    category="wav",
                    title="WAV PCM stream summary",
                    detail=f"{channels} ch, {rate} Hz, {width}-bit PCM.",
                    suggested_action="spectrogram",
                )
            )
    except wave.Error:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                category="wav",
                title="Malformed WAV header",
                detail="Standard wave module failed to parse audio frames.",
            )
        )

    return findings


def analyze_audio(data: bytes, format_name: str) -> list[Finding]:
    """Dispatch audio analysis according to real container format."""
    if format_name == "WAV":
        return analyze_wav(data)
    return []

