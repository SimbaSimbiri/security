"""Run the GitHub permission experiment with real, locally provided credentials.

Examples:
    python -m src.cli read
    python -m src.cli denied
    python -m src.cli allowed
    python -m src.cli verify
    python -m src.cli bad-token
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import requests

from .config import load_local_env
from .evidence import redact, save_evidence
from .github_client import GitHubClient, PROBE_PATH

FILENAMES = {
    "read": "01-read.txt",
    "denied": "02-denied.txt",
    "allowed": "03-allowed.txt",
    "verify": "04-verify.txt",
    "bad-token": "05-invalid-token.txt",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GitHub REST PAT access-control experiment")
    parser.add_argument("command", choices=tuple(FILENAMES))
    parser.add_argument("--owner", default="SimbaSimbiri")
    parser.add_argument("--repo", default="security-auth-lab")
    parser.add_argument(
        "--branch", default="feat/auth-api-lab",
        help="Git branch to read and update (default: feat/auth-api-lab)",
    )
    parser.add_argument("--evidence-dir", type=Path, default=Path("evidence"))
    args = parser.parse_args(argv)

    # A repository-local .env is optional. When present, its values replace
    # stale credentials from previous PowerShell experiments.
    load_local_env()

    env = "GH_WRITE_TOKEN" if args.command == "allowed" else "GH_READ_TOKEN"
    token = os.getenv(env, "")
    if args.command == "bad-token":
        token = "dummy-not-used"  # Real credentials not needed for the deliberate 401.
    if not token:
        print(f"Missing {env}. Set it locally; never paste tokens into code or the report.", file=sys.stderr)
        return 2
    try:
        client = GitHubClient(token, args.owner, args.repo, branch=args.branch)
        if args.command == "read":
            exchange = client.get_file("README.md")
            expected = {200}
        elif args.command == "denied":
            exchange = client.write_probe()
            expected = {403, 404}
        elif args.command == "allowed":
            exchange = client.write_probe()
            expected = {200, 201}
        elif args.command == "verify":
            exchange = client.get_file(PROBE_PATH)
            expected = {200}
        else:
            exchange = client.bad_token_probe()
            expected = {401}
        file_path = save_evidence(exchange, FILENAMES[args.command], args.evidence_dir)
        print(redact(exchange.formatted_evidence()))
        print(f"Saved redacted evidence: {file_path}")
        if exchange.status_code not in expected:
            print(
                f"Unexpected status {exchange.status_code} for {args.command}; "
                "inspect the response and do not claim the experiment passed.",
                file=sys.stderr,
            )
            return 1
        if args.command == "denied" and exchange.status_code == 404:
            print(
                "NOTE: 404 may mean inaccessible repository or another cause. "
                "This only demonstrates insufficient permission if the response "
                "and subsequent successful comparison establish that cause."
            )
        return 0
    except (ValueError, RuntimeError, requests.RequestException) as exc:
        print(redact(f"Error: {exc}"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
