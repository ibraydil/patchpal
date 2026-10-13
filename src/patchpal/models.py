import re
from typing import Literal

from pydantic import BaseModel

Ecosystem = Literal["PyPI", "npm"]
Reachability = Literal["vulnerable_code_called", "package_imported", "no_evidence_found"]
Verdict = Literal["relevant", "likely_false_positive", "dev_only"]


def canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


class Dependency(BaseModel):
    name: str
    version: str
    ecosystem: Ecosystem
    manifest: str
    dev_only: bool = False


class Advisory(BaseModel):
    id: str
    cve: str | None = None
    aliases: list[str] = []
    summary: str = ""
    details: str = ""
    cvss_vector: str | None = None
    fixed_versions: list[str] = []
    references: list[str] = []


class Enrichment(BaseModel):
    cvss_score: float | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    in_kev: bool = False


class Evidence(BaseModel):
    file: str
    line: int
    kind: Literal["import", "call"]
    code: str


class Assessment(BaseModel):
    likelihood: int
    impact: int
    score: int
    priority: Literal["P1", "P2", "P3", "P4"]
    formula_version: str


class Finding(BaseModel):
    dependency: Dependency
    advisory: Advisory
    enrichment: Enrichment
    symbols: list[str] = []
    evidence: list[Evidence] = []
    reachability: Reachability = "no_evidence_found"
    fix_version: str | None = None
    assessment: Assessment | None = None
    verdict: Verdict = "relevant"
    explanation: str = ""
    explained_by: Literal["llm", "rules"] = "rules"
