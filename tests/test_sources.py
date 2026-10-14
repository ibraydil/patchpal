import json
import os

import httpx
import respx

from patchpal.models import Dependency
from patchpal.sources.epss import EPSS_URL, fetch_epss
from patchpal.sources.kev import KEV_URL, load_kev_cves
from patchpal.sources.osv import QUERY_BATCH_URL, find_advisories, remove_duplicates, to_advisory
from patchpal.sources.severity import base_score

GHSA = {
    "id": "GHSA-6757-jp84-gxfx",
    "aliases": ["CVE-2020-1747", "PYSEC-2020-96"],
    "summary": "Improper Input Validation in PyYAML",
    "details": "The yaml.load function runs arbitrary code.",
    "severity": [
        {
            "type": "CVSS_V4",
            "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        },
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    ],
    "affected": [
        {
            "package": {"name": "PyYAML", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.3.1"}]}],
        },
        {"package": {"name": "other"}, "ranges": [{"events": [{"fixed": "9.9"}]}]},
    ],
    "references": [{"url": f"https://example.com/{n}"} for n in range(8)],
}
PYSEC = {"id": "PYSEC-2020-96", "aliases": ["CVE-2020-1747", "GHSA-6757-jp84-gxfx"]}


@respx.mock
def test_osv_returns_one_advisory_per_vulnerability():
    respx.post(QUERY_BATCH_URL).respond(
        json={"results": [{"vulns": [{"id": "PYSEC-2020-96"}, {"id": GHSA["id"]}]}, {}]}
    )
    respx.get(f"https://api.osv.dev/v1/vulns/{GHSA['id']}").respond(json=GHSA)
    respx.get("https://api.osv.dev/v1/vulns/PYSEC-2020-96").respond(json=PYSEC)
    dependencies = [
        Dependency(name="pyyaml", version="5.3", ecosystem="PyPI", manifest="r.txt"),
        Dependency(name="safe", version="1.0", ecosystem="PyPI", manifest="r.txt"),
    ]

    with httpx.Client() as client:
        advisories = find_advisories(client, dependencies)

    assert advisories[1] == []
    [advisory] = advisories[0]
    assert advisory.id == "GHSA-6757-jp84-gxfx"
    assert advisory.cve == "CVE-2020-1747"
    assert advisory.cvss_vector.startswith("CVSS:3.1")
    assert advisory.fixed_versions == ["5.3.1"]
    assert len(advisory.references) == 5


def test_fixed_versions_match_normalized_names():
    vuln = {
        "id": "X",
        "affected": [
            {"package": {"name": "Flask-CORS"}, "ranges": [{"events": [{"fixed": "3.0.9"}]}]}
        ],
    }

    assert to_advisory(vuln, "flask_cors").fixed_versions == ["3.0.9"]


def test_aliases_without_cve_are_deduplicated():
    ghsa = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["PYSEC-2020-1"]}
    pysec = {"id": "PYSEC-2020-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]}

    advisories = remove_duplicates([to_advisory(pysec, "x"), to_advisory(ghsa, "x")])

    assert [advisory.id for advisory in advisories] == ["GHSA-aaaa-bbbb-cccc"]


@respx.mock
def test_epss_scores():
    respx.get(EPSS_URL).respond(
        json={"data": [{"cve": "CVE-2020-1747", "epss": "0.0469", "percentile": "0.92"}]}
    )

    with httpx.Client() as client:
        scores = fetch_epss(client, ["CVE-2020-1747", "CVE-2020-1747"])

    assert scores == {"CVE-2020-1747": (0.0469, 0.92)}


@respx.mock
def test_kev_is_downloaded_once_and_cached(tmp_path):
    route = respx.get(KEV_URL).respond(
        text=json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
    )
    cache = tmp_path / "kev.json"

    with httpx.Client() as client:
        first = load_kev_cves(client, cache)
        second = load_kev_cves(client, cache)

    assert first == second == {"CVE-2021-44228"}
    assert route.call_count == 1


@respx.mock
def test_old_kev_cache_is_refreshed(tmp_path):
    route = respx.get(KEV_URL).respond(text=json.dumps({"vulnerabilities": []}))
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-1"}]}))
    os.utime(cache, (0, 0))

    with httpx.Client() as client:
        assert load_kev_cves(client, cache) == set()
    assert route.call_count == 1


def test_cvss_base_scores():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == 9.3
    assert base_score(None) is None
    assert base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") is None
