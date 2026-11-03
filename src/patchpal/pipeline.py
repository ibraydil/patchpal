import logging
from pathlib import Path

import httpx

from patchpal.agents.investigate import find_vulnerable_symbols
from patchpal.agents.llm import AgentTeam, Backend
from patchpal.agents.triage import TriageResult, triage
from patchpal.manifests import find_dependencies
from patchpal.models import Advisory, Dependency, Enrichment, Finding
from patchpal.prioritize import assess
from patchpal.reachability import find_evidence, summarize
from patchpal.sources.epss import fetch_epss
from patchpal.sources.kev import load_kev_cves
from patchpal.sources.osv import find_advisories
from patchpal.sources.severity import base_score
from patchpal.versions import choose_fix_version

logger = logging.getLogger("patchpal")


def scan(repo: Path, client: httpx.Client, llm: Backend | None) -> list[Finding]:
    dependencies = find_dependencies(repo)
    logger.info("found %d pinned dependencies", len(dependencies))
    findings = find_vulnerable_dependencies(client, dependencies)
    logger.info("found %d vulnerabilities", len(findings))
    for finding in findings:
        analyze(repo, finding, llm)
    return sorted(findings, key=lambda finding: -finding.assessment.score)


def find_vulnerable_dependencies(
    client: httpx.Client, dependencies: list[Dependency]
) -> list[Finding]:
    advisories = find_advisories(client, dependencies)
    pairs = [
        (dependency, advisory)
        for dependency, found in zip(dependencies, advisories, strict=True)
        for advisory in found
    ]
    epss = fetch_epss(client, [advisory.cve for _, advisory in pairs if advisory.cve])
    kev = load_kev_cves(client)
    return [new_finding(dependency, advisory, epss, kev) for dependency, advisory in pairs]


def new_finding(
    dependency: Dependency,
    advisory: Advisory,
    epss: dict[str, tuple[float, float]],
    kev: set[str],
) -> Finding:
    epss_score, epss_percentile = epss.get(advisory.cve, (None, None))
    enrichment = Enrichment(
        cvss_score=base_score(advisory.cvss_vector),
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        in_kev=advisory.cve in kev,
    )
    return Finding(dependency=dependency, advisory=advisory, enrichment=enrichment)


def analyze(
    repo: Path, finding: Finding, llm: Backend | None, symbols: list[str] | None = None
) -> None:
    if isinstance(llm, AgentTeam):
        llm.analyze(repo, finding)
        return
    if symbols is None:
        symbols = find_vulnerable_symbols(llm, finding.dependency.name, finding.advisory)
    apply_rules(repo, finding, symbols)
    apply_triage(finding, *triage(llm, finding))


def apply_rules(repo: Path, finding: Finding, symbols: list[str]) -> None:
    finding.symbols = symbols
    finding.evidence = find_evidence(repo, finding.dependency, finding.symbols)
    finding.reachability = summarize(finding.evidence)
    finding.fix_version = choose_fix_version(
        finding.dependency.version, finding.advisory.fixed_versions
    )
    finding.assessment = assess(finding)


def apply_triage(finding: Finding, result: TriageResult, source: str) -> None:
    finding.verdict = result.verdict
    finding.explanation = result.explanation
    finding.explained_by = source
