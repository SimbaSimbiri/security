"""Regression tests for credential leakage through API *response* URLs."""

from src.github_client import APIExchange
from src.redaction import redact
from scripts.check_submission import check
from scripts.sanitize_evidence import sanitize_evidence


def test_signed_url_query_token_is_hidden_but_url_path_is_preserved():
    raw = (
        '"download_url": '
        '"https://raw.githubusercontent.com/example/repo/file.txt?token=AZEBEXAMPLE123"'
    )
    cleaned = redact(raw)
    assert "AZEBEXAMPLE123" not in cleaned
    assert "?token=<REDACTED>" in cleaned
    assert "file.txt" in cleaned
    assert redact(cleaned) == cleaned


def test_other_query_credentials_and_json_fields_are_hidden():
    raw = (
        'https://api.example.com/f?ref=feature&access_token=abc123&sig=secret456\n'
        '{"access_token": "abc123", "token_type": "Bearer", "scope": "read"}'
    )
    cleaned = redact(raw)
    assert "abc123" not in cleaned
    assert "secret456" not in cleaned
    assert "ref=feature" in cleaned
    assert '"scope": "read"' in cleaned
    assert '"token_type": "Bearer"' in cleaned
    assert redact(cleaned) == cleaned


def test_directly_formatted_response_is_already_redacted():
    response = {
        "content": {
            "path": "lab-evidence/scope-demo.txt",
            "download_url": "https://raw.githubusercontent.com/a/b?token=TEMPORARY123",
        },
        "commit": {"sha": "abc123"},
    }
    exchange = APIExchange(
        method="PUT", url="https://api.github.com/repos/a/b/contents/file",
        request_headers_redacted={"Authorization": "Bearer <REDACTED>"},
        request_json=None, status_code=201, response_headers={}, response_json=response,
    )
    text = exchange.formatted_evidence()
    assert "TEMPORARY123" not in text
    assert '"sha": "abc123"' in text
    assert "?token=<REDACTED>" in text


def test_sanitizer_updates_existing_evidence_without_api_calls(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "03-allowed.txt").write_text(
        'HTTP status: 201\n"download_url": "https://host/file?token=temporary123"',
        encoding="utf-8",
    )
    scanned, changed = sanitize_evidence(evidence)
    assert (scanned, changed) == (1, 1)
    assert "temporary123" not in (evidence / "03-allowed.txt").read_text()
    assert sanitize_evidence(evidence) == (1, 0)


def test_report_checker_flags_leaked_signed_url_token():
    body = '"download_url": "https://host/file?token=temporary123"'
    assert any("credential" in x for x in check(body))
