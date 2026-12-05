"""Local credential loading must work without ever printing credentials."""

import os

from src import config


def test_local_env_overrides_stale_shell_token(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "GH_READ_TOKEN=github_pat_fresh_dummy_not_real\nGH_WRITE_TOKEN=write_dummy_not_real\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(config, "PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("GH_READ_TOKEN", "stale-token")
    monkeypatch.delenv("GH_WRITE_TOKEN", raising=False)

    assert config.load_local_env() is True
    assert os.environ["GH_READ_TOKEN"] == "github_pat_fresh_dummy_not_real"
    assert os.environ["GH_WRITE_TOKEN"] == "write_dummy_not_real"


def test_environment_variables_still_work_without_env_file(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("GH_READ_TOKEN", "shell-only-dummy")

    assert config.load_local_env() is False
    assert os.environ["GH_READ_TOKEN"] == "shell-only-dummy"
