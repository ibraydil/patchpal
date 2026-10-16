from pydantic import BaseModel

from patchpal.models import Advisory, Dependency, Enrichment, Finding
from patchpal.prioritize import assess


class FakeLLM:
    def __init__(self, answers: dict[str, BaseModel]):
        self.answers = answers
        self.prompts: list[str] = []

    def ask(self, prompt, schema):
        self.prompts.append(prompt)
        return self.answers[schema.__name__]


class BrokenLLM:
    def ask(self, prompt, schema):
        raise RuntimeError("model is down")


def make_finding(
    name="pyyaml",
    version="5.3",
    dev_only=False,
    cvss=9.8,
    percentile=0.92,
    in_kev=False,
    details="Unsafe use of yaml.load allows code execution.",
) -> Finding:
    finding = Finding(
        dependency=Dependency(
            name=name,
            version=version,
            ecosystem="PyPI",
            manifest="requirements.txt",
            dev_only=dev_only,
        ),
        advisory=Advisory(
            id="GHSA-6757-jp84-gxfx",
            cve="CVE-2020-1747",
            summary="Improper Input Validation in PyYAML",
            details=details,
            fixed_versions=["5.3.1"],
        ),
        enrichment=Enrichment(
            cvss_score=cvss, epss_score=0.0469, epss_percentile=percentile, in_kev=in_kev
        ),
        fix_version="5.3.1",
    )
    finding.assessment = assess(finding)
    return finding
