from collections import Counter

from patchpal.models import Finding
from patchpal.prioritize import FORMULA_VERSION

PRIORITIES = ["P1", "P2", "P3", "P4"]


def markdown_report(repo_name: str, findings: list[Finding]) -> str:
    parts = [
        f"# PatchPal report: {repo_name}",
        summary_line(findings),
        f"Priority formula version: `{FORMULA_VERSION}`",
    ]
    if findings:
        parts += [findings_table(findings), "## Details", *map(finding_details, findings)]
    else:
        parts.append("No known vulnerabilities found in pinned dependencies.")
    return "\n\n".join(parts) + "\n"


def summary_line(findings: list[Finding]) -> str:
    counts = Counter(finding.assessment.priority for finding in findings)
    return " · ".join(f"**{priority}**: {counts[priority]}" for priority in PRIORITIES)


def findings_table(findings: list[Finding]) -> str:
    rows = [
        "| Priority | Package | Advisory | CVSS | EPSS pct | KEV | Reachability | Fix |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for finding in findings:
        enrichment = finding.enrichment
        rows.append(
            f"| {finding.assessment.priority} "
            f"| {finding.dependency.name} {finding.dependency.version} "
            f"| {finding.advisory.id} "
            f"| {format_cvss(enrichment.cvss_score)} "
            f"| {format_epss(enrichment.epss_percentile)} "
            f"| {'yes' if enrichment.in_kev else 'no'} "
            f"| {finding.reachability} "
            f"| {finding.fix_version or '-'} |"
        )
    return "\n".join(rows)


def finding_details(finding: Finding) -> str:
    assessment = finding.assessment
    lines = [
        f"### {assessment.priority} · {finding.dependency.name} {finding.dependency.version}"
        f" · {finding.advisory.id}",
        f"- Summary: {finding.advisory.summary or '-'}",
        f"- CVE: {finding.advisory.cve or '-'}",
        f"- Manifest: `{finding.dependency.manifest}`"
        + (" (dev only)" if finding.dependency.dev_only else ""),
        f"- Score: likelihood {assessment.likelihood} × impact {assessment.impact}"
        f" = {assessment.score}",
        f"- Triage verdict: `{finding.verdict}` (explained by {finding.explained_by})",
        f"- Explanation: {finding.explanation}",
    ]
    if finding.symbols:
        lines.append(f"- Vulnerable symbols: {', '.join(f'`{s}`' for s in finding.symbols)}")
    lines += [f"- Evidence: `{item.file}:{item.line}` `{item.code}`" for item in finding.evidence]
    return "\n".join(lines)


def format_cvss(score: float | None) -> str:
    return "-" if score is None else f"{score:.1f}"


def format_epss(percentile: float | None) -> str:
    return "-" if percentile is None else f"{percentile:.2f}"
