import pytest

from patchpal.prioritize import impact_level, likelihood_level, priority_label
from tests.helpers import make_finding


@pytest.mark.parametrize(
    ("percentile", "in_kev", "reachability", "expected"),
    [
        (0.1, False, "no_evidence_found", 1),
        (0.5, False, "no_evidence_found", 2),
        (0.8, False, "package_imported", 3),
        (0.95, False, "no_evidence_found", 4),
        (0.95, False, "vulnerable_code_called", 5),
        (0.1, True, "no_evidence_found", 5),
        (None, False, "no_evidence_found", 2),
    ],
)
def test_likelihood_level(percentile, in_kev, reachability, expected):
    assert likelihood_level(percentile, in_kev, reachability) == expected


@pytest.mark.parametrize(
    ("cvss", "dev_only", "expected"),
    [
        (9.8, False, 5),
        (7.5, False, 4),
        (5.3, False, 3),
        (0.0, False, 1),
        (None, False, 3),
        (9.8, True, 3),
        (2.0, True, 1),
    ],
)
def test_impact_level(cvss, dev_only, expected):
    assert impact_level(cvss, dev_only) == expected


@pytest.mark.parametrize(
    ("score", "expected"),
    [(25, "P1"), (16, "P1"), (15, "P2"), (10, "P2"), (9, "P3"), (5, "P3"), (4, "P4"), (1, "P4")],
)
def test_priority_label(score, expected):
    assert priority_label(score) == expected


def test_kev_and_critical_cvss_is_p1():
    finding = make_finding(cvss=9.8, in_kev=True)

    assert finding.assessment.score == 25
    assert finding.assessment.priority == "P1"
    assert finding.assessment.formula_version == "1.1"


def test_new_cve_without_epss_is_not_treated_as_safe():
    finding = make_finding(cvss=9.5, percentile=None)

    assert finding.assessment.priority == "P2"


def test_dev_only_lowers_priority():
    production = make_finding(dev_only=False)
    dev = make_finding(dev_only=True)

    assert dev.assessment.score < production.assessment.score
