from __future__ import annotations

import base64
from unittest.mock import Mock

import pytest

from src.github_client import GitHubClient, PROBE_CONTENT, PROBE_PATH
from src.evidence import redact


def fake_response(status, body, headers=None):
    response = Mock()
    response.status_code = status
    response.json.return_value = body
    response.headers = headers or {}
    return response


def test_read_sends_bearer_header_but_never_logs_token():
    session = Mock()
    session.request.return_value = fake_response(
        200,
        {"name": "README.md", "path": "README.md", "sha": "123abc", "size": 100, "content": "AAA"},
        {"X-Accepted-GitHub-Permissions": "contents=read"},
    )
    client = GitHubClient("sensitive-test-token-value", "SimbaSimbiri", "security-auth-lab", session)
    exchange = client.get_file()
    sent = session.request.call_args.kwargs
    assert sent["headers"]["Authorization"] == "Bearer sensitive-test-token-value"
    assert sent["timeout"] == 20
    assert sent["headers"]["X-GitHub-Api-Version"]
    assert "sensitive-test-token-value" not in exchange.formatted_evidence()
    assert "Authorization: Bearer <REDACTED>" in exchange.formatted_evidence()
    assert '"sha": "123abc"' in exchange.formatted_evidence()
    assert '"content"' not in exchange.formatted_evidence()


def test_probe_does_not_write_until_preflight_check():
    session = Mock()
    session.request.side_effect = [
        fake_response(404, {"message": "Not Found"}),
        fake_response(403, {"message": "Resource not accessible by personal access token"}),
    ]
    client = GitHubClient("fake-token", "SimbaSimbiri", "security-auth-lab", session)
    exchange = client.write_probe()
    assert exchange.status_code == 403
    assert session.request.call_count == 2
    first, second = session.request.call_args_list
    assert first.args[0] == "GET"
    assert second.args[0] == "PUT"
    assert second.args[1].endswith(PROBE_PATH)
    assert "sha" not in second.kwargs["json"]
    assert base64.b64decode(second.kwargs["json"]["content"]).decode() == PROBE_CONTENT
    assert "fake-token" not in exchange.formatted_evidence()


def test_probe_existing_file_passes_sha():
    session = Mock()
    session.request.side_effect = [
        fake_response(200, {"path": PROBE_PATH, "sha": "existing-file-sha"}),
        fake_response(200, {"content": {"path": PROBE_PATH}, "commit": {"sha": "commit-sha"}}),
    ]
    exchange = GitHubClient("fake-token", "a", "b", session).write_probe()
    assert exchange.status_code == 200
    assert session.request.call_args.kwargs["json"]["sha"] == "existing-file-sha"


def test_probe_refuses_non_200_or_404_preflight():
    session = Mock()
    session.request.return_value = fake_response(401, {"message": "Bad credentials"})
    with pytest.raises(RuntimeError, match="no write request made"):
        GitHubClient("fake-token", "a", "b", session).write_probe()
    assert session.request.call_count == 1


def test_bad_token_never_uses_real_credential():
    session = Mock()
    session.request.return_value = fake_response(401, {"message": "Bad credentials"})
    client = GitHubClient("real-value-should-not-be-used", "a", "b", session)
    result = client.bad_token_probe()
    assert result.status_code == 401
    assert "real-value-should-not-be-used" not in session.request.call_args.kwargs["headers"]["Authorization"]


def test_client_rejects_bad_inputs():
    with pytest.raises(ValueError):
        GitHubClient("", "a", "b")
    with pytest.raises(ValueError):
        GitHubClient("present", "a/b", "b")
    client = GitHubClient("present", "a", "b")
    with pytest.raises(ValueError):
        client.contents_path("../anything")


def test_redaction_catches_common_credential_formats():
    text = "Authorization: Bearer ghp_" + "a" * 36 + "\nAnother github_pat_" + "x" * 50
    assert "ghp_" not in redact(text)
    assert "github_pat_" not in redact(text)
    assert "Authorization: Bearer <REDACTED>" in redact(text)


def test_feature_branch_used_consistently_for_preflight_and_write():
    session = Mock()
    session.request.side_effect = [
        fake_response(404, {"message": "Not Found"}),
        fake_response(201, {"content": {"path": PROBE_PATH}, "commit": {"sha": "new-sha"}}),
    ]
    client = GitHubClient("fake-token", "SimbaSimbiri", "security-auth-lab", session, branch="feat/auth-api-lab")
    exchange = client.write_probe()
    preflight, write = session.request.call_args_list
    assert "?ref=feat%2Fauth-api-lab" in preflight.args[1]
    assert write.kwargs["json"]["branch"] == "feat/auth-api-lab"
    assert "?ref=" not in write.args[1]
    assert exchange.status_code == 201
    assert '"branch": "feat/auth-api-lab"' in exchange.formatted_evidence()


def test_feature_branch_verify_reads_same_ref():
    session = Mock()
    session.request.return_value = fake_response(200, {"path": PROBE_PATH, "sha": "sha123"})
    client = GitHubClient("fake-token", "SimbaSimbiri", "security-auth-lab", session, branch="feat/auth-api-lab")
    client.get_file(PROBE_PATH)
    assert session.request.call_args.args[1].endswith(PROBE_PATH + "?ref=feat%2Fauth-api-lab")
