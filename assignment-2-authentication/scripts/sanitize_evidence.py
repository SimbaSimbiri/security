"""Redact previously saved evidence files, without rerunning API writes.

Existing evidence may predate improvements in URL-query credential redaction.
Only files matching evidence/*.txt are processed. Review before final commit.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from src.redaction import redact


def sanitize_evidence(directory: Path) -> tuple[int, int]:
    scanned = 0
    changed = 0
    if not directory.is_dir():
        return scanned, changed
    for path in sorted(directory.glob("*.txt")):
        scanned += 1
        before = path.read_text(encoding="utf-8")
        after = redact(before)
        if after != before:
            path.write_text(after, encoding="utf-8")
            changed += 1
    return scanned, changed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Redact existing local evidence transcripts")
    parser.add_argument("--evidence-dir", type=Path, default=Path("evidence"))
    args = parser.parse_args()
    scanned, changed = sanitize_evidence(args.evidence_dir)
    print(f"Evidence transcripts scanned: {scanned}; sanitized: {changed}.")
    print("Review all redacted transcripts before including them in auth-report.md.")
