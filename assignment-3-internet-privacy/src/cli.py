"""Analyze locally captured DNS files without querying any online service."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .dns_analysis import (CaptureError, check_dns_only, distinct_names,
                           extract_queries, question_counts, resolver_addresses)
from .reporting import sync_mapping, read_mapping, render_company_table


def analyse(capture: Path, out_dir: Path, tshark: str) -> int:
    questions = extract_queries(capture, tshark)
    names = distinct_names(questions)
    if not names:
        raise CaptureError('No plaintext DNS queries found. Confirm DoH was OFF, use the '
                           'active interface and check that the page was not cached.')
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / 'hostnames.txt').write_text('\n'.join(names) + '\n', encoding='utf-8')
    mapping_path = out_dir / 'domain-mapping.csv'
    mapping = sync_mapping(mapping_path, names)
    counts = question_counts(questions)
    resolvers = resolver_addresses(questions)
    summary = [f'# Local DNS analysis: {capture.name}',
               '', f'**Unique queried hostnames:** {len(names)}',
               f'**Total DNS questions in capture:** {sum(counts.values())}',
               f'**Query destination IPs:** {", ".join(resolvers)}',
               '', '## Every distinct queried hostname', '']
    summary += [f'- `{name}` ({counts[name]} question packet(s))' for name in names]
    summary += ['', '## Verified owner and party classification', '']
    try:
        summary.append(render_company_table(names, mapping))
    except ValueError as error:
        summary.append('**Not yet verified.** Complete `domain-mapping.csv` with '
                       'the company, first/third-party classification, and a '
                       'verification source for every hostname.\n')
        summary.append('The application intentionally does not guess company ownership.\n')
    (out_dir / 'summary.md').write_text('\n'.join(summary) + '\n', encoding='utf-8')
    print(f'Distinct hostnames: {len(names)}; resolver IPs: {", ".join(resolvers)}')
    print(f'Local artifacts: {out_dir / "hostnames.txt"}, {mapping_path}, '
          f'{out_dir / "summary.md"}')
    return 0


def compare(first: Path, second: Path, out: Path, tshark: str) -> int:
    first_names = set(distinct_names(extract_queries(first, tshark)))
    second_names = set(distinct_names(extract_queries(second, tshark)))
    if not first_names or not second_names:
        raise CaptureError('Both comparison captures must contain real plaintext DNS questions')
    only_a, only_b = sorted(first_names - second_names), sorted(second_names - first_names)
    shared = sorted(first_names & second_names)
    lines = [f'# DNS comparison: {first.name} vs {second.name}', '',
             f'- First capture unique hostnames: **{len(first_names)}**',
             f'- Second capture unique hostnames: **{len(second_names)}**',
             f'- Shared hostnames: **{len(shared)}**',
             '- These are hostname-set counts, not company or third-party counts.',
             '', '## Only in first capture', '']
    lines.extend(f'- `{x}`' for x in only_a)
    lines += ['', '## Only in second capture', '']
    lines.extend(f'- `{x}`' for x in only_b)
    lines += ['', '## Shared', '']
    lines.extend(f'- `{x}`' for x in shared)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(f'Comparison saved locally: {out}')
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Local Wireshark DNS privacy lab analyzer')
    parser.add_argument('--tshark', default='tshark', help='TShark executable or full Windows path')
    subs = parser.add_subparsers(dest='command', required=True)
    p_analyze = subs.add_parser('analyze', help='Extract real DNS query names and prepare a manual ownership table')
    p_analyze.add_argument('capture', type=Path)
    p_analyze.add_argument('--out', type=Path, default=Path('analysis/primary'))
    p_verify = subs.add_parser('validate', help='Check the required submission pcap contains DNS packets only')
    p_verify.add_argument('capture', type=Path)
    p_compare = subs.add_parser('compare', help='Compare hostname sets of two actual unencrypted captures')
    p_compare.add_argument('first', type=Path)
    p_compare.add_argument('second', type=Path)
    p_compare.add_argument('--out', type=Path, default=Path('analysis/comparison.md'))
    args = parser.parse_args(argv)
    try:
        if args.command == 'analyze':
            return analyse(args.capture, args.out, args.tshark)
        if args.command == 'compare':
            return compare(args.first, args.second, args.out, args.tshark)
        total, non_dns = check_dns_only(args.capture, args.tshark)
        print(f'Captured frames: {total}; frames not decoded as DNS: {non_dns}')
        if total == 0 or non_dns > 0:
            print('Not a DNS-only submission capture. Export only Displayed DNS packets.', file=sys.stderr)
            return 1
        print('DNS-only packet-file check passed. Review names for unrelated/private lookups.')
        return 0
    except (CaptureError, ValueError) as error:
        print(f'Error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
