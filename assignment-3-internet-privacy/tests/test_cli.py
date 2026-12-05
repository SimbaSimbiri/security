from pathlib import Path
import pytest

from src import cli
from src.dns_analysis import DNSQuestion, CaptureError


def test_analyze_produces_local_artifacts_without_claiming_company(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'extract_queries', lambda *a: [
        DNSQuestion('a.example', '192.0.2.53'), DNSQuestion('b.example', '192.0.2.53')])
    output = tmp_path / 'analysis'
    assert cli.analyse(tmp_path / 'dns.pcap', output, 'tshark') == 0
    assert (output / 'hostnames.txt').read_text() == 'a.example\nb.example\n'
    assert 'Not yet verified' in (output / 'summary.md').read_text()
    assert (output / 'domain-mapping.csv').exists()


def test_compare_creates_real_set_difference_without_invented_classifications(tmp_path, monkeypatch):
    def fake_extract(cap, tshark):
        if cap.name == 'a.pcap':
            return [DNSQuestion(x, '192.0.2.1') for x in ('a.example', 'shared.example')]
        return [DNSQuestion(x, '192.0.2.2') for x in ('b.example', 'shared.example')]
    monkeypatch.setattr(cli, 'extract_queries', fake_extract)
    output = tmp_path / 'comparison.md'
    assert cli.compare(Path('a.pcap'), Path('b.pcap'), output, 'tshark') == 0
    text = output.read_text()
    assert 'Only in first capture' in text
    assert '`a.example`' in text and '`b.example`' in text
    assert 'not company or third-party counts' in text


def test_analyze_refuses_empty_dns_capture(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'extract_queries', lambda *a: [])
    with pytest.raises(CaptureError, match='No plaintext DNS queries'):
        cli.analyse(Path('dns.pcap'), tmp_path / 'analysis', 'tshark')
