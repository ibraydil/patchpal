import json

import pytest

from patchpal import cli
from patchpal.sandbox import SandboxRun
from tests.helpers import make_finding


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\n")
    monkeypatch.setattr(cli, "scan_repo", lambda path, llm: [make_finding()])
    return tmp_path


def test_scan_writes_markdown_and_json(repo, tmp_path):
    report = tmp_path / "report.md"
    data = tmp_path / "report.json"

    code = cli.main(["scan", str(repo), "--output", str(report), "--json", str(data), "--no-llm"])

    assert code == 0
    assert "pyyaml 5.3" in report.read_text()
    assert json.loads(data.read_text())[0]["fix_version"] == "5.3.1"


def test_fix_upgrades_after_passing_tests(repo, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_tests", lambda *args: SandboxRun(passed=True, log=""))

    code = cli.main(["fix", str(repo), "pyyaml", "--no-llm"])

    assert code == 0
    assert (repo / "requirements.txt").read_text() == "pyyaml==5.3.1\n"
    assert "Review the change" in capsys.readouterr().out


def test_fix_needs_human_when_tests_fail(repo, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_tests", lambda *args: SandboxRun(passed=False, log="boom"))

    code = cli.main(["fix", str(repo), "pyyaml", "--no-llm"])

    assert code == 1
    assert "needs_human: tests fail" in capsys.readouterr().out


def test_fix_refuses_major_upgrade_by_default(repo, monkeypatch, capsys):
    finding = make_finding()
    finding.fix_version = "6.0"
    monkeypatch.setattr(cli, "scan_repo", lambda path, llm: [finding])

    code = cli.main(["fix", str(repo), "pyyaml", "--skip-tests", "--no-llm"])

    assert code == 1
    assert "new major version" in capsys.readouterr().out
    assert (repo / "requirements.txt").read_text() == "pyyaml==5.3\n"


def test_open_pr_needs_token(repo, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    code = cli.main(["fix", str(repo), "pyyaml", "--skip-tests", "--open-pr", "--no-llm"])

    assert code == 1
    assert "GITHUB_TOKEN" in capsys.readouterr().out


def test_fix_unknown_package(repo, capsys):
    assert cli.main(["fix", str(repo), "django", "--no-llm"]) == 0
    assert "No known vulnerabilities for django" in capsys.readouterr().out


def test_fix_warns_about_advisories_without_fix(repo, monkeypatch, capsys):
    unfixed = make_finding()
    unfixed.fix_version = None
    monkeypatch.setattr(cli, "scan_repo", lambda path, llm: [make_finding(), unfixed])

    cli.main(["fix", str(repo), "PyYAML", "--skip-tests", "--no-llm"])

    assert "no fix exists yet for GHSA-6757-jp84-gxfx" in capsys.readouterr().out
