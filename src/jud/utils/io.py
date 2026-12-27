"""Safe file reading, hashing, and ./jud_out/ artifact helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path

DEFAULT_OUTPUT_DIR = Path("jud_out")
HASH_CHUNK_SIZE = 65_536


def resolve_input_file(path: str | Path) -> Path:
    """Validate that the target path exists and points to a regular file."""
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"File not found: {target}")
    if not target.is_file():
        raise ValueError(f"Path is not a regular file: {target}")
    return target


def read_file_bytes(path: str | Path) -> bytes:
    """Read the full contents of a validated file."""
    target = resolve_input_file(path)
    return target.read_bytes()


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest in chunks without loading large files at once."""
    target = resolve_input_file(path)
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        while chunk := handle.read(HASH_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_output_dir(output_dir: str | Path = DEFAULT_OUTPUT_DIR) -> Path:
    """Create and return the output directory used for extracted artifacts."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    return out


def format_size(size_bytes: int) -> str:
    """Format byte counts into a compact, human-readable string."""
    value = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{size_bytes} B"

