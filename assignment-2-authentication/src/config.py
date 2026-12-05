"""Load repository-local credentials without printing or persisting them elsewhere."""

from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_local_env() -> bool:
    """Prefer the local .env over stale shell credentials, when the file exists.

    With no .env file, variables already supplied by the shell/CI are preserved.
    This function never emits credential values.
    """
    return load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=True)
