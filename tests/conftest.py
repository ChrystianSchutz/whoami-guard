import pytest


_SESSION_ENV_VARS = (
    "CLAUDE_SESSION_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "AGY_CONVERSATION_ID",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
    "ANTIGRAVITY_APP_DATA_DIR",
)


@pytest.fixture(autouse=True)
def _clean_harness_session_env(monkeypatch):
    """Keep tests hermetic regardless of which agent harness runs pytest."""
    for key in _SESSION_ENV_VARS:
        monkeypatch.delenv(key, raising=False)
