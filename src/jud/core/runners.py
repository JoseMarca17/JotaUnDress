"""Safe optional wrappers around external CTF CLI tools (zsteg, steghide, stegseek, exiftool)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess

SUPPORTED_TOOLS = ("zsteg", "steghide", "stegseek", "exiftool")


@dataclass(slots=True)
class ToolResult:
    """Normalized output of an optional external tool invocation."""

    tool: str
    available: bool
    returncode: int | None
    stdout: str
    stderr: str


def available_tools() -> dict[str, str | None]:
    """Map each optional tool name to its resolved path on $PATH (or None)."""
    return {tool: shutil.which(tool) for tool in SUPPORTED_TOOLS}


def run_external_tool(tool: str, args: list[str], timeout: int = 30) -> ToolResult:
    """Run an external tool safely with timeout and no shell interpolation."""
    if tool not in SUPPORTED_TOOLS:
        raise ValueError(f"Unsupported tool: {tool!r}")

    binary = shutil.which(tool)
    if binary is None:
        return ToolResult(
            tool=tool,
            available=False,
            returncode=None,
            stdout="",
            stderr=f"'{tool}' is not installed or not in PATH.",
        )

    try:
        proc = subprocess.run(
            [binary, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool=tool,
            available=True,
            returncode=-1,
            stdout="",
            stderr=f"'{tool}' timed out after {timeout}s.",
        )

    return ToolResult(
        tool=tool,
        available=True,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def run_exiftool(target: str | Path, timeout: int = 20) -> ToolResult:
    """Run exiftool on the target file."""
    return run_external_tool("exiftool", [str(target)], timeout=timeout)


def run_zsteg(target: str | Path, timeout: int = 30) -> ToolResult:
    """Run zsteg on a PNG/BMP image."""
    return run_external_tool("zsteg", [str(target)], timeout=timeout)

