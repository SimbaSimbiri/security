"""Basic submission preflight: structure, evidence, placeholders, secret patterns."""

from __future__ import annotations

import re
from pathlib import Path

from src.redaction import redact

HEADINGS = [
    "## 1. Access-Control Scheme",
    "## 2. The App",
    "## 3. Auth-Flow Trace",
    "## 4. Token-Leak Threat Model",
    "## 5. Proof It Works",
    "## 6. Reflection & Tinkering",
    "## 7. (Extra credit) Scope/Refresh Demonstration",
    "## Appendix: AI usage (if any)",
]


def check(report_text: str) -> list[str]:
    problems: list[str] = []
    positions = [report_text.find(heading) for heading in HEADINGS]
    if any(pos < 0 for pos in positions) or positions != sorted(positions):
        problems.append("Required report headings are missing or out of order")
    for name in ("READ", "READ_PROOF", "DENIED", "ALLOWED", "VERIFY"):
        if f"<!-- BEGIN EVIDENCE {name} -->\n```text" not in report_text:
            problems.append(f"Missing genuine captured evidence: {name}")
    for marker in ("YOUR_NAME", "FILL_IN", "TODO_OBSERVATION", "PENDING_REAL_RUN"):
        if marker in report_text:
            problems.append(f"Unresolved placeholder: {marker}")
    if re.search(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b", report_text):
        problems.append("Possible live fine-grained PAT in report!")
    if re.search(r"\bgh(?:p|o|u|s|r)_[A-Za-z0-9]{12,}\b", report_text):
        problems.append("Possible live classic/OAuth PAT in report!")
    if redact(report_text) != report_text:
        problems.append(
            "Possible credential or signed-URL query token in report; "
            "run the evidence sanitizer and review the report"
        )
    return problems


if __name__ == "__main__":
    report = Path("auth-report.md")
    if not report.is_file():
        raise SystemExit("Missing auth-report.md")
    found = check(report.read_text(encoding="utf-8"))
    if found:
        print("PRE-SUBMISSION CHECK NOT YET COMPLETE:")
        for item in found:
            print(f"- {item}")
        raise SystemExit(1)
    print("Local preflight passed. Manually review accuracy, privacy and rubric before submitting.")
