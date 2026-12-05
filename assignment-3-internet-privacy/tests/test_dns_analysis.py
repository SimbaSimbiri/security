from pathlib import Path
from types import SimpleNamespace
import pytest

from src import dns_analysis as dns


def test_normalize_fqdn_case_and_final_dot():
    assert dns.normalize_name('   WWW.Example.ORG. ') == 'www.example.org'


def test_parser_reads_query_names_and_resolver_destinations():
    raw = 'www.example.org\t192.0.2.53\t\ncdn.example.org.\t\t2001:db8::53\n'
    assert dns.parse_tshark_rows(raw) == [
        dns.DNSQuestion('www.example.org', '192.0.2.53'),
        dns.DNSQuestion('cdn.example.org', '2001:db8::53'),
    ]


def test_parser_handles_multiple_questions_and_missing_destinations():
    assert dns.parse_tshark_rows('One.EXAMPLE.,two.example\t\t') == [
        dns.DNSQuestion('one.example', '(not decoded)'),
        dns.DNSQuestion('two.example', '(not decoded)'),
    ]


def test_distinct_preserves_first_appearance_even_with_repeat_types():
    queries = [dns.DNSQuestion(n, '192.0.2.1') for n in ['a.test', 'b.test', 'a.test']]
    assert dns.distinct_names(queries) == ['a.test', 'b.test']
    assert dns.question_counts(queries)['a.test'] == 2


def test_resolvers_do_not_conflate_two_ips():
    questions = [dns.DNSQuestion('one.example', ip) for ip in
                 ['192.0.2.1', '192.0.2.2', '192.0.2.1']]
    assert dns.resolver_addresses(questions) == ['192.0.2.1', '192.0.2.2']


def test_tshark_invocation_filters_queries_not_dns_responses(tmp_path, monkeypatch):
    cap = tmp_path / 'dns.pcap'
    cap.write_bytes(b'fake capture only for mocked unit test')
    seen = []
    def fake_run(args, **kwargs):
        seen.append(args)
        return SimpleNamespace(returncode=0, stdout='a.test\t192.0.2.53\t\n', stderr='')
    monkeypatch.setattr(dns.subprocess, 'run', fake_run)
    got = dns.extract_queries(cap)
    assert got[0].name == 'a.test'
    assert any('dns.flags.response == 0' in arg for arg in seen[0])
    assert '-r' in seen[0]


def test_tshark_missing_produces_clear_message(tmp_path, monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError()
    monkeypatch.setattr(dns.subprocess, 'run', missing)
    cap = tmp_path / 'dns.pcap'
    cap.touch()
    with pytest.raises(dns.CaptureError, match='TShark not found'):
        dns.extract_queries(cap)


def test_dns_only_validation_detects_extra_packets(tmp_path, monkeypatch):
    cap = tmp_path / 'capture.pcap'
    cap.touch()
    outputs = iter(['1\n2\n3\n', '2\n'])
    monkeypatch.setattr(dns, '_run_tshark', lambda *a, **kw: next(outputs))
    assert dns.check_dns_only(cap) == (3, 1)


def test_no_nonexistent_capture_allowed(tmp_path):
    with pytest.raises(dns.CaptureError, match='does not exist'):
        dns.extract_queries(tmp_path / 'absent.pcap')
