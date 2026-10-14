from cvss import CVSS3, CVSS4


def base_score(vector: str | None) -> float | None:
    if not vector:
        return None
    if vector.startswith("CVSS:4"):
        return float(CVSS4(vector).base_score)
    if vector.startswith("CVSS:3"):
        return float(CVSS3(vector).base_score)
    return None
