from patchpal.models import Evidence
from patchpal.pull_request import pull_request_body, pull_request_title
from patchpal.report import markdown_report
from patchpal.sandbox import SandboxRun
from tests.helpers import make_finding


def test_report_lists_findings_by_priority():
    finding = make_finding(in_kev=True)
    finding.evidence = [Evidence(file="app.py", line=3, kind="call", code="yaml.load(x)")]

    report = markdown_report("demo", [finding])

    assert "# PatchPal report: demo" in report
    assert "**P1**: 1 · **P2**: 0 · **P3**: 0 · **P4**: 0" in report
    assert "| P1 | pyyaml 5.3 | GHSA-6757-jp84-gxfx | 9.8 | 0.92 | yes |" in report
    assert "`app.py:3` `yaml.load(x)`" in report


def test_empty_report():
    assert "No known vulnerabilities" in markdown_report("demo", [])


def test_pull_request_text():
    finding = make_finding()
    finding.explanation = "Score 15 means P2."

    body = pull_request_body([finding], "5.3", "5.3.1", SandboxRun(passed=True, log=""))

    assert pull_request_title("pyyaml", "5.3.1") == (
        "Upgrade pyyaml to 5.3.1 to fix known vulnerabilities"
    )
    assert "from `5.3` to `5.3.1`" in body
    assert "CVE-2020-1747" in body
    assert "No evidence found in the code. This does not prove the code is safe." in body
    assert "Tests in sandbox: **passed**" in body
    assert "never merges" in body
