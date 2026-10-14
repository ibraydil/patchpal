import httpx

EPSS_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100


def fetch_epss(client: httpx.Client, cves: list[str]) -> dict[str, tuple[float, float]]:
    scores = {}
    unique_cves = sorted(set(cves))
    for start in range(0, len(unique_cves), BATCH_SIZE):
        batch = unique_cves[start : start + BATCH_SIZE]
        response = client.get(EPSS_URL, params={"cve": ",".join(batch)})
        response.raise_for_status()
        for row in response.json()["data"]:
            scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
    return scores
