import pytest

from patchpal.agents import llm
from patchpal.agents.llm import BudgetExceeded, CallBudget, create_llm, detect_provider

PROVIDER_VARIABLES = [
    "PATCHPAL_LLM",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GENAI_USE_VERTEXAI",
]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in PROVIDER_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def test_no_keys_means_no_llm():
    assert detect_provider() is None
    assert create_llm() is None


def test_claude_key_selects_claude(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(llm, "ClaudeLLM", lambda model: f"claude:{model}")

    assert detect_provider() == "claude"
    assert create_llm() == "claude:claude-opus-5-5"


def test_provider_can_be_forced(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setenv("PATCHPAL_LLM", "gemini")
    monkeypatch.setattr(llm, "GeminiLLM", lambda model: f"gemini:{model}")

    assert create_llm() == "gemini:gemini-2.5-flash"


def test_budget_stops_extra_calls():
    budget = CallBudget(max_calls=1)
    budget.spend()

    with pytest.raises(BudgetExceeded):
        budget.spend()
