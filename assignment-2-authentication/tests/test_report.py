from __future__ import annotations

from pathlib import Path

from scripts.check_submission import HEADINGS, check
from scripts.compile_report import compile_report


def test_report_has_required_headings_in_order():
    report = Path("auth-report.md").read_text(encoding="utf-8")
    positions = [report.index(heading) for heading in HEADINGS]
    assert positions == sorted(positions)


def test_compiler_embeds_local_text_and_can_be_re_run(tmp_path):
    report = tmp_path / "auth-report.md"
    report.write_text("<!-- BEGIN EVIDENCE READ -->\nPending\n<!-- END EVIDENCE READ -->", encoding="utf-8")
    # Fill missing markers to reflect full report skeleton.
    body = report.read_text()
    for key in ("DENIED", "ALLOWED", "VERIFY", "INVALID", "READ_PROOF"):
        body += f"\n<!-- BEGIN EVIDENCE {key} -->\nPending\n<!-- END EVIDENCE {key} -->"
    report.write_text(body)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "01-read.txt").write_text("GET /private\nAuthorization: Bearer ghp_" + "a" * 36)
    compile_report(report, evidence)
    first = report.read_text()
    assert "```text" in first
    assert "ghp_" not in first
    assert "Bearer <REDACTED>" in first
    compile_report(report, evidence)
    assert report.read_text() == first


def test_checker_flags_missing_evidence_and_placeholders():
    issues = check("## 1. Access-Control Scheme\nTODO_OBSERVATION")
    assert any("headings" in issue for issue in issues)
    assert any("READ" in issue for issue in issues)
    assert any("placeholder" in issue for issue in issues)
