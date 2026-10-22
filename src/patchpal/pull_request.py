from patchpal.models import Finding
from patchpal.report import format_cvss, format_epss
from patchpal.sandbox import SandboxRun


def pull_request_title(package: str, version: str) -> str:
    return f"Upgrade {package} to {version} to fix known vulnerabilities"


def pull_request_body(
    findings: list[Finding], old_version: str, new_version: str, tests: SandboxRun
) -> str:
    package = findings[0].dependency.name
    lines = [
        f"PatchPal upgrades **{package}** from `{old_version}` to `{new_version}`.",
        "",
        "| Priority | Advisory | CVE | CVSS | EPSS pct | KEV |",
        "|---|---|---|---|---|---|",
    ]
    for finding in findings:
        enrichment = finding.enrichment
        lines.append(
            f"| {finding.assessment.priority} | {finding.advisory.id} "
            f"| {finding.advisory.cve or '-'} | {format_cvss(enrichment.cvss_score)} "
            f"| {format_epss(enrichment.epss_percentile)} "
            f"| {'yes' if enrichment.in_kev else 'no'} |"
        )
    lines += ["", "### Reachability evidence"]
    evidence = {(item.file, item.line, item.code) for f in findings for item in f.evidence}
    lines += [f"- `{file}:{line}` `{code}`" for file, line, code in sorted(evidence)] or [
        "- No evidence found in the code. This does not prove the code is safe."
    ]
    lines += [
        "",
        "### Why this priority",
        *[f"- {finding.advisory.id}: {finding.explanation}" for finding in findings],
        "",
        "### Tests",
        f"Tests in sandbox: **{'passed' if tests.passed else 'failed'}**",
        "",
        "_PatchPal never merges pull requests. A human reviews and merges._",
    ]
    return "\n".join(lines)
