"""Conservative local structural preflight, not a substitute for human grading."""
from __future__ import annotations
import re
from pathlib import Path

HEADINGS = [
    '## 1. Setup',
    '## 2. Unencrypted DNS Capture',
    '## 3. Domain → Company → First/Third-Party Table',
    '## 4. Who Can See Your Activity & Concerns',
    '## 5. Encrypted DNS Repeat',
    '## 6. Privacy Tradeoffs: ISP vs Resolver Trust, SNI, ECH',
    '## 7. Reflection & Tinkering',
    '## 8. (Extra credit) Two-Resolver or Cross-Site Comparison',
    '## Appendix: AI usage (if any)',
]


def check(text: str, dns_exists: bool) -> list[str]:
    problems: list[str] = []
    positions = [text.find(x) for x in HEADINGS]
    if any(p == -1 for p in positions) or positions != sorted(positions):
        problems.append('Missing or out-of-order required report headings')
    if re.search(r'(?m)^# Internet Privacy Lab — \[NAME\]', text):
        problems.append('Replace the title placeholder with the author name')
    if re.search(r'\[[A-Z][A-Z_0-9/; -]{3,}\]', text):
        problems.append('Report contains unfilled evidence or observation placeholders')
    if 'PASTE_DISTINCT_HOSTNAMES' in text or 'PASTE_VERIFIED_DOMAIN' in text:
        problems.append('Raw query-name list and company table are not populated')
    if not dns_exists:
        problems.append('Required dns.pcap is missing')
    if re.search(r'(?i)(github_pat_[a-z0-9_]{12,}|gh[pousr]_[a-z0-9]{12,})', text):
        problems.append('Potential token included in report')
    return problems


def main() -> int:
    path = Path('privacy-report.md')
    if not path.is_file():
        print('Missing privacy-report.md')
        return 1
    problems = check(path.read_text(encoding='utf-8'), Path('dns.pcap').is_file())
    if problems:
        print('PRE-SUBMISSION CHECK NOT COMPLETE:')
        for item in problems:
            print(' - ' + item)
        return 1
    print('Structural preflight passed. Manually check capture validity, attributions, privacy and evidence.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
