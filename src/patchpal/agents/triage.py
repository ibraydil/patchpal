import logging

from pydantic import BaseModel

from patchpal.agents.llm import LLM
from patchpal.agents.safety import facts_in, unknown_facts, wrap_untrusted
from patchpal.models import Finding, Verdict
from patchpal.report import format_epss

logger = logging.getLogger("patchpal")


class TriageResult(BaseModel):
    verdict: Verdict
    explanation: str


def triage(llm: LLM | None, finding: Finding) -> tuple[TriageResult, str]:
    if llm is not None:
        result = ask_llm(llm, finding)
        if result is not None:
            return result, "llm"
    return rule_based_triage(finding), "rules"


def ask_llm(llm: LLM, finding: Finding) -> TriageResult | None:
    facts = known_facts(finding)
    try:
        result = llm.ask(build_prompt(finding, facts), TriageResult)
    except Exception as error:
        logger.warning("triage agent failed, using rules: %s", error)
        return None
    return checked_result(result, finding)


def checked_result(result: TriageResult, finding: Finding) -> TriageResult | None:
    invented = unknown_facts(result.explanation, facts_in(known_facts(finding)))
    if invented:
        logger.warning("triage agent invented facts %s, using rules", invented)
        return None
    return result


def rule_based_triage(finding: Finding) -> TriageResult:
    verdict = "dev_only" if finding.dependency.dev_only else "relevant"
    return TriageResult(verdict=verdict, explanation=rule_based_explanation(finding))


def rule_based_explanation(finding: Finding) -> str:
    enrichment = finding.enrichment
    assessment = finding.assessment
    cvss = "unknown" if enrichment.cvss_score is None else enrichment.cvss_score
    kev = "is" if enrichment.in_kev else "is not"
    fix = f"Upgrade to {finding.fix_version}." if finding.fix_version else "No fixed version yet."
    return (
        f"{finding.dependency.name} {finding.dependency.version} is affected by "
        f"{finding.advisory.id}. CVSS {cvss}, EPSS percentile "
        f"{format_epss(enrichment.epss_percentile)}, it {kev} in CISA KEV. "
        f"Reachability: {finding.reachability}. "
        f"Score {assessment.score} -> {assessment.priority}. {fix}"
    )


def known_facts(finding: Finding) -> str:
    enrichment = finding.enrichment
    assessment = finding.assessment
    return (
        f"package: {finding.dependency.name}\n"
        f"installed_version: {finding.dependency.version}\n"
        f"dev_only: {finding.dependency.dev_only}\n"
        f"advisory_id: {finding.advisory.id}\n"
        f"cve: {finding.advisory.cve}\n"
        f"cvss_score: {enrichment.cvss_score}\n"
        f"epss_score: {enrichment.epss_score}\n"
        f"epss_percentile: {enrichment.epss_percentile}\n"
        f"in_cisa_kev: {enrichment.in_kev}\n"
        f"reachability: {finding.reachability}\n"
        f"evidence_lines: {len(finding.evidence)}\n"
        f"fix_version: {finding.fix_version}\n"
        f"likelihood: {assessment.likelihood}\n"
        f"impact: {assessment.impact}\n"
        f"score: {assessment.score}\n"
        f"priority: {assessment.priority}\n"
    )


def build_prompt(finding: Finding, facts: str) -> str:
    return (
        "Decide if this finding is relevant, likely_false_positive or dev_only, "
        "and explain the priority in 2-3 sentences for a developer. "
        "The priority is already computed by code; do not change it, only explain it. "
        "Every number or id you mention must be copied exactly from the facts below.\n\n"
        f"FACTS\n{facts}\n"
        + wrap_untrusted("ADVISORY", finding.advisory.summary + "\n\n" + finding.advisory.details)
    )
