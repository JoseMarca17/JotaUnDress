"""NumPy-powered image filter engine for StegOnline++ analysis with lazy RAM caching."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

FILTER_CATEGORIES: dict[str, list[str]] = {
    "Bit Planes": [
        *[f"R{b}" for b in range(8)],
        *[f"G{b}" for b in range(8)],
        *[f"B{b}" for b in range(8)],
        *[f"A{b}" for b in range(8)],
    ],
    "Combined": [f"RGB{b}" for b in range(8)],
    "Channels & Logic": [
        "Original",
        "Full R",
        "Full G",
        "Full B",
        "Full A",
        "Invert",
        "R XOR G",
        "R XOR B",
        "G XOR B",
        "abs(R-G)",
    ],
    "Enhance": [
        "Contrast Stretch",
        "Alpha Boost",
        "Palette Shuffle",
    ],
}


@dataclass(slots=True)
class FilterEngine:
    """Apply and cache visual steganography filters on an RGBA NumPy array."""

    rgba: Any
    seed: int = 1337
    palette_indices: Any = None
    _cache: dict[tuple[str, int], Any] | None = None

    def __post_init__(self) -> None:
        self._cache = {}

    @classmethod
    def from_path(cls, image_path: str) -> "FilterEngine":
        """Load an image from disk via Pillow + NumPy (requires [gui] extra)."""
        import numpy as np
        from PIL import Image

        with Image.open(image_path) as img:
            palette_indices = np.array(img, dtype=np.uint8) if img.mode == "P" else None
            rgba = np.array(img.convert("RGBA"), dtype=np.uint8)
        return cls(rgba=rgba, palette_indices=palette_indices)

    def clear_cache(self) -> None:
        """Invalidate cached filter frames (e.g. after shuffling the palette)."""
        if self._cache is not None:
            self._cache.clear()

    def reshuffle_palette(self) -> None:
        """Advance the random seed used by Palette Shuffle and clear its cache."""
        self.seed += 1
        self.clear_cache()

    def apply(self, name: str) -> Any:
        """Return an RGB uint8 NumPy array for the requested filter name."""
        import numpy as np

        cache_key = (name, self.seed if name == "Palette Shuffle" else 0)
        if self._cache is not None and cache_key in self._cache:
            return self._cache[cache_key]

        r, g, b, a = self.rgba[:, :, 0], self.rgba[:, :, 1], self.rgba[:, :, 2], self.rgba[:, :, 3]

        if name == "Original":
            result = self.rgba[:, :, :3].copy()
        elif name in ("R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7"):
            result = self._bit_plane(r, int(name[1]), np)
        elif name in ("G0", "G1", "G2", "G3", "G4", "G5", "G6", "G7"):
            result = self._bit_plane(g, int(name[1]), np)
        elif name in ("B0", "B1", "B2", "B3", "B4", "B5", "B6", "B7"):
            result = self._bit_plane(b, int(name[1]), np)
        elif name in ("A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7"):
            result = self._bit_plane(a, int(name[1]), np)
        elif name.startswith("RGB") and len(name) == 4 and name[3].isdigit():
            bit = int(name[3])
            cr = ((r >> bit) & 1) * 255
            cg = ((g >> bit) & 1) * 255
            cb = ((b >> bit) & 1) * 255
            result = np.stack([cr, cg, cb], axis=-1).astype(np.uint8)
        elif name == "Full R":
            result = np.stack([r, np.zeros_like(r), np.zeros_like(r)], axis=-1)
        elif name == "Full G":
            result = np.stack([np.zeros_like(g), g, np.zeros_like(g)], axis=-1)
        elif name == "Full B":
            result = np.stack([np.zeros_like(b), np.zeros_like(b), b], axis=-1)
        elif name == "Full A":
            result = np.stack([a, a, a], axis=-1)
        elif name == "Invert":
            result = 255 - self.rgba[:, :, :3]
        elif name == "R XOR G":
            plane = np.bitwise_xor(r, g)
            result = np.stack([plane, plane, plane], axis=-1)
        elif name == "R XOR B":
            plane = np.bitwise_xor(r, b)
            result = np.stack([plane, plane, plane], axis=-1)
        elif name == "G XOR B":
            plane = np.bitwise_xor(g, b)
            result = np.stack([plane, plane, plane], axis=-1)
        elif name == "abs(R-G)":
            plane = np.abs(r.astype(np.int16) - g.astype(np.int16)).astype(np.uint8)
            result = np.stack([plane, plane, plane], axis=-1)
        elif name == "Contrast Stretch":
            rgb = self.rgba[:, :, :3].astype(np.float32)
            low = float(rgb.min())
            high = float(rgb.max())
            if high > low:
                result = ((rgb - low) * (255.0 / (high - low))).astype(np.uint8)
            else:
                result = self.rgba[:, :, :3].copy()
        elif name == "Alpha Boost":
            mask = np.where(a < 255, 255, 0).astype(np.uint8)
            result = np.stack([mask, np.zeros_like(mask), mask], axis=-1)
        elif name == "Palette Shuffle":
            rng = np.random.default_rng(self.seed)
            lut = rng.integers(0, 256, size=(256, 3), dtype=np.uint8)
            if self.palette_indices is not None:
                result = lut[self.palette_indices]
            else:
                gray = (0.299 * r + 0.587 * g + 0.114 * b).astype(np.uint8)
                result = lut[gray]
        else:
            raise ValueError(f"Unknown filter: {name!r}")

        if self._cache is not None:
            self._cache[cache_key] = result
        return result

    @staticmethod
    def _bit_plane(channel: Any, bit: int, np_mod: Any) -> Any:
        plane = (((channel >> bit) & 1) * 255).astype(np_mod.uint8)
        return np_mod.stack([plane, plane, plane], axis=-1)

