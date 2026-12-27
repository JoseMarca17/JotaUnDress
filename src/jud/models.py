"""Data models shared across the triage engine, CLI tables, and GUI viewer."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """How urgently a finding deserves attention during CTF triage."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class FileFamily(str, Enum):
    """High-level format families supported by JotaUndress analyzers."""

    IMAGE = "image"
    AUDIO = "audio"
    DOCUMENT = "document"
    ARCHIVE = "archive"
    TEXT = "text"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class FileIdentity:
    """Detected real file format compared against its filename extension."""

    format_name: str
    family: FileFamily
    expected_extensions: tuple[str, ...]
    actual_extension: str
    magic_hex: str
    is_mismatch: bool
    polyglot_hints: list[str] = field(default_factory=list)


@dataclass(slots=True)
class EntropyRegion:
    """A contiguous byte range whose Shannon entropy stands out."""

    offset: int
    length: int
    entropy: float


@dataclass(slots=True)
class EntropyProfile:
    """Global and block-level Shannon entropy summary for a file."""

    global_entropy: float
    block_size: int
    block_values: list[float] = field(default_factory=list)
    high_regions: list[EntropyRegion] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    """A single actionable observation reported by an analyzer."""

    severity: Severity
    category: str
    title: str
    detail: str
    offset: int | None = None
    length: int | None = None
    suggested_action: str | None = None


@dataclass(slots=True)
class RecommendedAction:
    """A next-step action shown in the CLI menu and GUI sidebar."""

    action_id: str
    label: str
    reason: str
    available: bool = True


@dataclass(slots=True)
class AnalysisReport:
    """Unified Phase-1 triage result consumed by both CLI and GUI."""

    file_path: str
    file_name: str
    size_bytes: int
    sha256: str
    identity: FileIdentity
    entropy: EntropyProfile
    findings: list[Finding] = field(default_factory=list)
    actions: list[RecommendedAction] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-friendly dictionary."""
        data = asdict(self)
        data["identity"]["family"] = self.identity.family.value
        for finding in data["findings"]:
            finding["severity"] = finding["severity"].value
        return data

