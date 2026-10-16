from packaging.version import InvalidVersion, Version

from patchpal.models import Finding


def parse(version: str) -> Version | None:
    try:
        return Version(version)
    except InvalidVersion:
        return None


def choose_fix_version(installed: str, fixed_versions: list[str]) -> str | None:
    current = parse(installed)
    if current is None:
        return None
    candidates = sorted(
        version for version in map(parse, fixed_versions) if version and version > current
    )
    same_major = [version for version in candidates if version.major == current.major]
    choices = same_major or candidates
    return str(choices[0]) if choices else None


def is_major_upgrade(installed: str, target: str) -> bool:
    current, new = parse(installed), parse(target)
    return bool(current and new and new.major > current.major)


def version_fixing_all(findings: list[Finding]) -> str | None:
    versions = [parse(finding.fix_version) for finding in findings if finding.fix_version]
    versions = [version for version in versions if version]
    return str(max(versions)) if versions else None
