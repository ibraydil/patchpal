from patchpal.agents.investigate import VulnerableSymbols, find_vulnerable_symbols
from patchpal.agents.triage import TriageResult, triage
from tests.helpers import BrokenLLM, FakeLLM, make_finding


def test_symbols_must_appear_in_advisory():
    finding = make_finding(details="Calling yaml.load with untrusted input is unsafe.")
    llm = FakeLLM(
        {"VulnerableSymbols": VulnerableSymbols(symbols=["yaml.load", "eval_all", "x;y"])}
    )

    assert find_vulnerable_symbols(llm, "pyyaml", finding.advisory) == ["yaml.load"]


def test_no_llm_means_no_symbols():
    assert find_vulnerable_symbols(None, "pyyaml", make_finding().advisory) == []


def test_broken_llm_means_no_symbols():
    assert find_vulnerable_symbols(BrokenLLM(), "pyyaml", make_finding().advisory) == []


def test_triage_uses_llm_explanation_with_known_facts():
    answer = TriageResult(
        verdict="relevant", explanation="CVSS 9.8 and EPSS percentile 0.92 give score 15."
    )
    result, source = triage(FakeLLM({"TriageResult": answer}), make_finding())

    assert source == "llm"
    assert result == answer


def test_triage_rejects_invented_facts():
    answer = TriageResult(verdict="relevant", explanation="Also affected by CVE-2099-0001.")

    result, source = triage(FakeLLM({"TriageResult": answer}), make_finding())

    assert source == "rules"
    assert "CVE-2099-0001" not in result.explanation


def test_triage_without_llm_uses_rules():
    result, source = triage(None, make_finding(dev_only=True))

    assert source == "rules"
    assert result.verdict == "dev_only"
    assert "GHSA-6757-jp84-gxfx" in result.explanation
    assert "Upgrade to 5.3.1" in result.explanation


def test_triage_survives_broken_llm():
    result, source = triage(BrokenLLM(), make_finding())

    assert source == "rules"
    assert result.verdict == "relevant"


def test_triage_rejects_wrong_priority_and_integers():
    answer = TriageResult(verdict="relevant", explanation="This is P1 with score 25.")

    _, source = triage(FakeLLM({"TriageResult": answer}), make_finding())

    assert source == "rules"
