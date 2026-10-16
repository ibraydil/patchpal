from patchpal.versions import choose_fix_version, is_major_upgrade, version_fixing_all
from tests.helpers import make_finding


def test_picks_smallest_fix_in_same_major():
    assert choose_fix_version("2.10", ["2.10.1", "2.11.3", "3.1.4"]) == "2.10.1"


def test_falls_back_to_next_major_when_needed():
    assert choose_fix_version("2.10", ["3.1.4", "3.1.3"]) == "3.1.3"


def test_ignores_older_and_invalid_versions():
    assert choose_fix_version("5.3", ["5.1", "not-a-version", "5.4"]) == "5.4"


def test_returns_none_without_fix():
    assert choose_fix_version("1.0", []) is None


def test_major_upgrade_detection():
    assert is_major_upgrade("2.10", "3.0.0")
    assert not is_major_upgrade("2.10", "2.11.3")


def test_version_fixing_all_findings_is_the_highest():
    first, second = make_finding(), make_finding()
    second.fix_version = "5.4"

    assert version_fixing_all([first, second]) == "5.4"
