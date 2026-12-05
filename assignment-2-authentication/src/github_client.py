"""Minimal GitHub REST client for a reproducible permissions experiment.

No credentials are persisted. API exchanges retain a REDACTED copy of request
headers, not the live Authorization header used for transport.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

import requests

from .redaction import redact

API_BASE = "https://api.github.com"
API_VERSION = "2026-03-10"
PROBE_PATH = "lab-evidence/scope-demo.txt"
PROBE_CONTENT = (
    "Security API lab: fine-grained PAT permission boundary.\n"
    "This file is intentionally harmless and contains no credentials.\n"
)

SAFE_RESPONSE_HEADER_NAMES = (
    "X-GitHub-Request-Id",
    "X-Accepted-GitHub-Permissions",
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "X-RateLimit-Resource",
)


@dataclass(frozen=True)
class APIExchange:
    method: str
    url: str
    request_headers_redacted: dict[str, str]
    request_json: dict[str, Any] | None
    status_code: int
    response_headers: dict[str, str]
    response_json: Any

    def formatted_evidence(self) -> str:
        """Return an audit-friendly, intentionally redacted text transcript."""
        import json

        lines = [f"{self.method} {self.url} HTTP/1.1"]
        for name, value in self.request_headers_redacted.items():
            lines.append(f"{name}: {value}")
        if self.request_json is not None:
            lines += ["", "Request JSON:", json.dumps(self.request_json, indent=2)]

        response = self.response_json
        # The full contents API response includes base64 data. A genuine excerpt
        # is clearer and avoids copying arbitrary repository file contents.
        if isinstance(response, dict) and self.method == "GET" and self.status_code == 200:
            if "sha" in response and "path" in response:
                response = {
                    key: response[key]
                    for key in ("type", "name", "path", "sha", "size", "encoding")
                    if key in response
                }
                lines += ["", "Response JSON (selected original fields; not the full body):"]
            else:
                lines += ["", "Response JSON:"]
        else:
            lines += ["", "Response JSON:"]

        lines += [f"HTTP status: {self.status_code}"]
        for name, value in self.response_headers.items():
            lines.append(f"{name}: {value}")
        lines += [json.dumps(response, indent=2, ensure_ascii=False)]
        return redact("\n".join(lines) + "\n")


class GitHubClient:
    def __init__(
        self,
        token: str,
        owner: str,
        repo: str,
        session: requests.Session | None = None,
        branch: str | None = None,
    ) -> None:
        if not token or not token.strip():
            raise ValueError("A token must be set in the relevant environment variable")
        if not owner or not repo or "/" in owner or "/" in repo:
            raise ValueError("Provide owner and repository names, not URL paths")
        self._token = token.strip()
        self.owner = owner
        self.repo = repo
        if branch is not None and not branch.strip():
            raise ValueError("Branch must be nonempty when specified")
        self.branch = branch
        self.session = session if session is not None else requests.Session()

    @property
    def repo_api_path(self) -> str:
        return f"/repos/{quote(self.owner, safe='')}/{quote(self.repo, safe='')}"

    def request(
        self, method: str, path: str, payload: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> APIExchange:
        if not path.startswith("/") or "?" in path or "#" in path:
            raise ValueError("Expected a fixed GitHub REST path without query parameters")
        if method not in {"GET", "PUT"}:
            raise ValueError("Only the GET and PUT methods are supported for this lab")
        url = API_BASE + path
        if params:
            url += "?" + urlencode(params)
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "security-auth-lab/1.0",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        response = self.session.request(
            method, url, headers=headers, json=payload, timeout=20
        )
        try:
            body: Any = response.json()
        except ValueError:
            # Some errors can return plain text or an empty body.
            body = {"response_text": response.text[:2000]}
        safe_headers = dict(headers)
        safe_headers["Authorization"] = "Bearer <REDACTED>"
        matched = {
            key: response.headers[key]
            for key in SAFE_RESPONSE_HEADER_NAMES
            if key in response.headers
        }
        return APIExchange(method, url, safe_headers, payload, response.status_code, matched, body)

    def contents_path(self, path: str) -> str:
        if not path or path.startswith("/") or ".." in path.split("/"):
            raise ValueError("Invalid relative repository path")
        quoted = "/".join(quote(part, safe="") for part in path.split("/"))
        return f"{self.repo_api_path}/contents/{quoted}"

    def get_file(self, path: str = "README.md") -> APIExchange:
        params = {"ref": self.branch} if self.branch is not None else None
        return self.request("GET", self.contents_path(path), params=params)

    def write_probe(self) -> APIExchange:
        """Create/update ONLY a harmless, fixed lab file using Contents API.

        Preflight supplies a SHA when updating, preventing a misleading 422 that
        could otherwise be mistaken for an authorization failure.
        """
        preflight = self.get_file(PROBE_PATH)
        if preflight.status_code == 200:
            if not isinstance(preflight.response_json, dict) or not preflight.response_json.get("sha"):
                raise RuntimeError("Existing target file has no SHA; refusing to overwrite")
            sha = preflight.response_json["sha"]
        elif preflight.status_code == 404:
            sha = None
        else:
            raise RuntimeError(
                f"Could not determine target state (preflight HTTP {preflight.status_code}); "
                "no write request made"
            )
        payload: dict[str, Any] = {
            "message": "lab: demonstrate fine-grained PAT contents permission",
            "content": base64.b64encode(PROBE_CONTENT.encode("utf-8")).decode("ascii"),
        }
        if sha is not None:
            payload["sha"] = sha
        if self.branch is not None:
            payload["branch"] = self.branch
        return self.request("PUT", self.contents_path(PROBE_PATH), payload)

    def bad_token_probe(self) -> APIExchange:
        """Trigger a deliberate 401 without using or exposing the real token."""
        other = GitHubClient("deliberately-invalid-token-for-lab", self.owner, self.repo, self.session)
        return other.request("GET", "/user")
