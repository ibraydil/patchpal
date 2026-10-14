import httpx

from patchpal.models import Advisory, Dependency, canonical_name

QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 500
PREFERRED_SOURCES = ("GHSA-", "CVE-")


def find_advisories(client: httpx.Client, dependencies: list[Dependency]) -> list[list[Advisory]]:
    ids_per_dependency = query_vulnerability_ids(client, dependencies)
    details = {
        vuln_id: fetch_vulnerability(client, vuln_id) for vuln_id in unique(ids_per_dependency)
    }
    return [
        remove_duplicates([to_advisory(details[vuln_id], dependency.name) for vuln_id in ids])
        for dependency, ids in zip(dependencies, ids_per_dependency, strict=True)
    ]


def query_vulnerability_ids(
    client: httpx.Client, dependencies: list[Dependency]
) -> list[list[str]]:
    ids = []
    for start in range(0, len(dependencies), BATCH_SIZE):
        batch = dependencies[start : start + BATCH_SIZE]
        queries = [to_query(dependency) for dependency in batch]
        response = client.post(QUERY_BATCH_URL, json={"queries": queries})
        response.raise_for_status()
        for result in response.json()["results"]:
            ids.append([vuln["id"] for vuln in result.get("vulns", [])])
    return ids


def to_query(dependency: Dependency) -> dict:
    package = {"name": dependency.name, "ecosystem": dependency.ecosystem}
    return {"package": package, "version": dependency.version}


def fetch_vulnerability(client: httpx.Client, vuln_id: str) -> dict:
    response = client.get(VULN_URL.format(id=vuln_id))
    response.raise_for_status()
    return response.json()


def unique(ids_per_dependency: list[list[str]]) -> list[str]:
    return sorted({vuln_id for ids in ids_per_dependency for vuln_id in ids})


def to_advisory(vuln: dict, package_name: str) -> Advisory:
    return Advisory(
        id=vuln["id"],
        cve=find_cve(vuln),
        aliases=vuln.get("aliases", []),
        summary=vuln.get("summary", ""),
        details=vuln.get("details", ""),
        cvss_vector=find_cvss_vector(vuln),
        fixed_versions=find_fixed_versions(vuln, package_name),
        references=[reference["url"] for reference in vuln.get("references", [])][:5],
    )


def find_cve(vuln: dict) -> str | None:
    for vuln_id in [vuln["id"], *vuln.get("aliases", [])]:
        if vuln_id.startswith("CVE-"):
            return vuln_id
    return None


def find_cvss_vector(vuln: dict) -> str | None:
    vectors = {item["type"]: item["score"] for item in vuln.get("severity", [])}
    return vectors.get("CVSS_V3") or vectors.get("CVSS_V4")


def find_fixed_versions(vuln: dict, package_name: str) -> list[str]:
    fixed = []
    for affected in vuln.get("affected", []):
        affected_name = affected.get("package", {}).get("name", "")
        if canonical_name(affected_name) != canonical_name(package_name):
            continue
        for version_range in affected.get("ranges", []):
            fixed += [event["fixed"] for event in version_range["events"] if "fixed" in event]
    return sorted(set(fixed))


def remove_duplicates(advisories: list[Advisory]) -> list[Advisory]:
    kept = []
    seen = set()
    for advisory in sorted(advisories, key=source_rank):
        names = {advisory.id, *advisory.aliases}
        if names & seen:
            continue
        seen |= names
        kept.append(advisory)
    return kept


def source_rank(advisory: Advisory) -> tuple[bool, str]:
    return (not advisory.id.startswith(PREFERRED_SOURCES), advisory.id)
