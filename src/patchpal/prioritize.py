import math

from patchpal.models import Assessment, Finding, Reachability

FORMULA_VERSION = "1.1"
UNKNOWN_EPSS_PERCENTILE = 0.5
UNKNOWN_CVSS_IMPACT = 3


def assess(finding: Finding) -> Assessment:
    enrichment = finding.enrichment
    likelihood = likelihood_level(
        enrichment.epss_percentile, enrichment.in_kev, finding.reachability
    )
    impact = impact_level(enrichment.cvss_score, finding.dependency.dev_only)
    score = likelihood * impact
    return Assessment(
        likelihood=likelihood,
        impact=impact,
        score=score,
        priority=priority_label(score),
        formula_version=FORMULA_VERSION,
    )


def likelihood_level(
    epss_percentile: float | None, in_kev: bool, reachability: Reachability
) -> int:
    if in_kev:
        return 5
    if epss_percentile is None:
        epss_percentile = UNKNOWN_EPSS_PERCENTILE
    level = 1 + (epss_percentile >= 0.5) + (epss_percentile >= 0.8) + (epss_percentile >= 0.95)
    if reachability == "vulnerable_code_called":
        level += 1
    return level


def impact_level(cvss_score: float | None, dev_only: bool) -> int:
    level = UNKNOWN_CVSS_IMPACT if cvss_score is None else max(1, math.ceil(cvss_score / 2))
    if dev_only:
        level -= 2
    return max(1, level)


def priority_label(score: int) -> str:
    if score >= 16:
        return "P1"
    if score >= 10:
        return "P2"
    if score >= 5:
        return "P3"
    return "P4"
