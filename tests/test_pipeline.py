import json

import httpx
import pytest
import respx

from patchpal.agents.investigate import VulnerableSymbols
from patchpal.agents.triage import TriageResult
from patchpal.pipeline import scan
from patchpal.sources.epss import EPSS_URL
from patchpal.sources.kev import KEV_URL
from patchpal.sources.osv import QUERY_BATCH_URL
from tests.helpers import FakeLLM
from tests.test_sources import GHSA


@pytest.fixture
def demo_repo(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\nrequests==2.32.4\n")
    (tmp_path / "app.py").write_text("import yaml\nyaml.load(text)\n")
    return tmp_path


@pytest.fixture
def mocked_sources(tmp_path, monkeypatch):
    monkeypatch.setattr("patchpal.sources.kev.CACHE_FILE", tmp_path / "cache" / "kev.json")
    with respx.mock:
        respx.post(QUERY_BATCH_URL).respond(json={"results": [{"vulns": [{"id": GHSA["id"]}]}, {}]})
        respx.get(f"https://api.osv.dev/v1/vulns/{GHSA['id']}").respond(json=GHSA)
        respx.get(EPSS_URL).respond(
            json={"data": [{"cve": "CVE-2020-1747", "epss": "0.0469", "percentile": "0.92"}]}
        )
        respx.get(KEV_URL).respond(text=json.dumps({"vulnerabilities": []}))
        yield


def run_scan(repo, llm):
    with httpx.Client() as client:
        return scan(repo, client, llm)


def test_scan_without_llm(demo_repo, mocked_sources):
    [finding] = run_scan(demo_repo, None)

    assert finding.dependency.name == "pyyaml"
    assert finding.enrichment.cvss_score == 9.8
    assert finding.enrichment.epss_percentile == 0.92
    assert finding.reachability == "package_imported"
    assert finding.fix_version == "5.3.1"
    assert finding.assessment.priority == "P2"
    assert finding.explained_by == "rules"


def test_scan_with_llm_finds_vulnerable_call(demo_repo, mocked_sources):
    llm = FakeLLM(
        {
            "VulnerableSymbols": VulnerableSymbols(symbols=["yaml.load"]),
            "TriageResult": TriageResult(verdict="relevant", explanation="Score 20 is P1."),
        }
    )

    [finding] = run_scan(demo_repo, llm)

    assert finding.reachability == "vulnerable_code_called"
    assert finding.evidence[-1].code == "yaml.load(text)"
    assert finding.assessment.score == 20
    assert finding.assessment.priority == "P1"
    assert finding.explained_by == "llm"
