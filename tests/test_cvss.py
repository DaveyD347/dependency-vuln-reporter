import pytest

from depvuln.cvss import base_score_v3
from depvuln.model import Severity


@pytest.mark.parametrize(
    "vector,score",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
        ("CVSS:3.0/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_known_scores(vector, score):
    assert base_score_v3(vector) == score


@pytest.mark.parametrize(
    "vector",
    ["CVSS:2.0/AV:N", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AVN"],
)
def test_bad_vectors(vector):
    with pytest.raises(ValueError):
        base_score_v3(vector)


def test_severity_bands():
    assert Severity.from_score(9.0) is Severity.CRITICAL
    assert Severity.from_score(8.9) is Severity.HIGH
    assert Severity.from_score(4.0) is Severity.MODERATE
    assert Severity.from_score(0.1) is Severity.LOW
    assert Severity.from_score(0.0) is Severity.UNKNOWN
    assert Severity.from_score(None) is Severity.UNKNOWN
    assert Severity.parse("medium") is Severity.MODERATE
    assert Severity.parse("bogus") is Severity.UNKNOWN
    assert Severity.UNKNOWN.label == "Unrated"
