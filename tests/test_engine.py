"""Integration tests for Phase-1 triage orchestration."""

from pathlib import Path

from jud.core.engine import run_triage
from jud.models import FileFamily, Severity


def test_triage_reports_mismatch_finding(tmp_path: Path) -> None:
    fake_png = tmp_path / "decoy.png"
    fake_png.write_bytes(b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 32)

    report = run_triage(fake_png)
    assert report.identity.is_mismatch is True
    assert report.identity.format_name == "ZIP"
    assert any(f.severity == Severity.CRITICAL for f in report.findings)

    payload = report.to_dict()
    assert payload["identity"]["family"] == "archive"
    assert payload["findings"][0]["severity"] == "critical"


def test_triage_image_suggests_viewer_and_lsb(tmp_path: Path) -> None:
    img = tmp_path / "pic.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)

    report = run_triage(img)
    assert report.identity.family == FileFamily.IMAGE
    action_ids = {action.action_id for action in report.actions}
    assert "viewer" in action_ids
    assert "lsb" in action_ids

