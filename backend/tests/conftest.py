import pytest


@pytest.fixture(autouse=True)
def no_real_ai_keys(monkeypatch):
    """Tests never use real AI keys from the developer's settings file or shell."""
    for key in ("ANTHROPIC_API_KEY", "ANTHROPIC_MODEL", "AI_PROVIDER"):
        monkeypatch.delenv(key, raising=False)
