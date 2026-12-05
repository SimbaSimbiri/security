"""Insert redacted on-disk experiment transcripts into auth-report.md.

Run after the commands in README.md. Safe to re-run; markers are preserved.
The final report must be personally reviewed before committing.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from src.evidence import redact

EVIDENCE_FILES = {
    "READ": "01-read.txt",
    "READ_PROOF": "01-read.txt",
    "DENIED": "02-denied.txt",
    "ALLOWED": "03-allowed.txt",
    "VERIFY": "04-verify.txt",
    "INVALID": "05-invalid-token.txt",
}


def compile_report(report: Path, evidence_dir: Path) -> list[str]:
    body = report.read_text(encoding="utf-8")
    inserted: list[str] = []
    for key, filename in EVIDENCE_FILES.items():
        start = f"<!-- BEGIN EVIDENCE {key} -->"
        end = f"<!-- END EVIDENCE {key} -->"
        expression = re.compile(re.escape(start) + r".*?" + re.escape(end), re.DOTALL)
        if not expression.search(body):
            raise ValueError(f"Missing report evidence markers for {key}")
        path = evidence_dir / filename
        if not path.exists():
            continue
        evidence = redact(path.read_text(encoding="utf-8").strip())
        # No assumptions or fabricated responses: only embed captured text.
        replacement = f"{start}\n```text\n{evidence}\n```\n{end}"
        body = expression.sub(lambda _: replacement, body, count=1)
        inserted.append(key)
    report.write_text(body, encoding="utf-8")
    return inserted


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=Path("auth-report.md"))
    parser.add_argument("--evidence-dir", type=Path, default=Path("evidence"))
    args = parser.parse_args()
    done = compile_report(args.report, args.evidence_dir)
    print("Inserted verified local evidence blocks:", ", ".join(done) if done else "none yet")
    print("Review auth-report.md, complete personal observations and run check_submission.py")
