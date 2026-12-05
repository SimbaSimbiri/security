"""Extract on-wire DNS questions from Wireshark capture files using TShark.

Only query packets are counted. Response packets repeat question names and
would otherwise inflate per-name observations. No public lookup or HTTP
request is performed by this module.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import subprocess


class CaptureError(RuntimeError):
    """A capture cannot be read or is unsuitable for this analysis."""


@dataclass(frozen=True)
class DNSQuestion:
    name: str
    resolver_ip: str


def normalize_name(value: str) -> str:
    """Canonicalize DNS question spelling, retaining distinct queried FQDNs."""
    return value.strip().rstrip('.').lower()


def parse_tshark_rows(output: str) -> list[DNSQuestion]:
    """Parse TShark's tab-separated name, IPv4 destination, IPv6 destination fields.

    -E occurrence=a may combine multiple question names with commas. No row is
    discarded just because a resolver IP is missing from TShark's output.
    """
    result: list[DNSQuestion] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        columns = line.split('\t')
        while len(columns) < 3:
            columns.append('')
        names, ipv4, ipv6 = columns[:3]
        destination = ipv4.strip() or ipv6.strip() or '(not decoded)'
        for raw_name in names.split(','):
            name = normalize_name(raw_name)
            if name:
                result.append(DNSQuestion(name, destination))
    return result


def _run_tshark(tshark: str, args: list[str]) -> str:
    try:
        completed = subprocess.run(
            [tshark, *args], capture_output=True, text=True,
            encoding='utf-8', errors='replace', check=False,
        )
    except FileNotFoundError as error:
        raise CaptureError(
            f'TShark not found: {tshark!r}. Install its Wireshark component, '
            'add it to PATH or supply --tshark with its full path.'
        ) from error
    if completed.returncode != 0:
        raise CaptureError(f'TShark failed: {completed.stderr.strip() or completed.stdout.strip()}')
    return completed.stdout


def extract_queries(capture: Path, tshark: str = 'tshark') -> list[DNSQuestion]:
    if not capture.is_file():
        raise CaptureError(f'Capture does not exist: {capture}')
    result = _run_tshark(tshark, [
        '-r', str(capture), '-Y', 'dns && dns.flags.response == 0 && dns.qry.name',
        '-T', 'fields', '-e', 'dns.qry.name', '-e', 'ip.dst',
        '-e', 'ipv6.dst', '-E', 'separator=/t', '-E', 'occurrence=a',
        '-E', 'aggregator=,',
    ])
    return parse_tshark_rows(result)


def check_dns_only(capture: Path, tshark: str = 'tshark') -> tuple[int, int]:
    """Return (total decoded frames, frames not recognized as DNS)."""
    if not capture.is_file():
        raise CaptureError(f'Capture does not exist: {capture}')
    all_frames = _run_tshark(tshark, ['-r', str(capture), '-T', 'fields', '-e', 'frame.number'])
    other_frames = _run_tshark(tshark, [
        '-r', str(capture), '-Y', '!dns', '-T', 'fields', '-e', 'frame.number',
    ])
    return (sum(bool(line.strip()) for line in all_frames.splitlines()),
            sum(bool(line.strip()) for line in other_frames.splitlines()))


def distinct_names(questions: list[DNSQuestion]) -> list[str]:
    """Preserve first-appearance ordering rather than sorting names into fiction."""
    return list(dict.fromkeys(query.name for query in questions))


def question_counts(questions: list[DNSQuestion]) -> Counter[str]:
    return Counter(query.name for query in questions)


def resolver_addresses(questions: list[DNSQuestion]) -> list[str]:
    return list(dict.fromkeys(query.resolver_ip for query in questions))
