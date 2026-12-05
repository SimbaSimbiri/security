"""Redact secrets in captured HTTP transcripts and API response bodies.

This is defense in depth, not a replacement for manual review before publishing.
GitHub can return *temporary download credentials* in response URLs even when
request Authorization headers have already been redacted.
"""

from __future__ import annotations

import re

_PATTERNS = (
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bgh(?:p|o|u|s|r)_[A-Za-z0-9]{12,}\b"),
)

_AUTH_HEADER = re.compile(
    r"(?im)^(Authorization\s*:\s*(?:Bearer|token)\s+)(?!<REDACTED>)(\S+)"
)

# Query arguments can themselves be credentials. In particular, GitHub's
# private-repository Contents API may return download_url with ?token=... .
# Keep the parameter name and URL path as evidence while removing its value.
_URL_SECRET_PARAM = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|client_secret|api_key|apikey|"
    r"auth|key|signature|sig|code|x-amz-signature|x-amz-credential|"
    r"x-amz-security-token)=)([^&#\s\"'<>\\]+)"
)

# Defensive handling for OAuth-style token JSON, should an endpoint expose it.
# Only known credential fields are replaced; other JSON response evidence stays.
_JSON_SECRET_FIELD = re.compile(
    r'(?i)("(?:token|access_token|refresh_token|client_secret|api_key|secret|'
    r'authorization)"\s*:\s*")([^"\r\n]*)(")'
)


def redact(text: str) -> str:
    """Return a redacted copy of an HTTP transcript or JSON evidence text."""
    for pattern in _PATTERNS:
        text = pattern.sub("<REDACTED>", text)
    text = _AUTH_HEADER.sub(r"\1<REDACTED>", text)
    text = _URL_SECRET_PARAM.sub(r"\1<REDACTED>", text)
    text = _JSON_SECRET_FIELD.sub(r"\1<REDACTED>\3", text)
    return text
