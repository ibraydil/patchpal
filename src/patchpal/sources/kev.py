import json
import time
from pathlib import Path

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_FILE = Path.home() / ".cache" / "patchpal" / "kev.json"
ONE_DAY = 24 * 60 * 60


def load_kev_cves(client: httpx.Client, cache_file: Path = CACHE_FILE) -> set[str]:
    if not is_fresh(cache_file):
        response = client.get(KEV_URL)
        response.raise_for_status()
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(response.text)
    catalog = json.loads(cache_file.read_text())
    return {item["cveID"] for item in catalog["vulnerabilities"]}


def is_fresh(cache_file: Path) -> bool:
    return cache_file.exists() and time.time() - cache_file.stat().st_mtime < ONE_DAY
