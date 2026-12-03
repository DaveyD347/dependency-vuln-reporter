import pytest

from depvuln.versions import (
    InvalidVersion,
    compare,
    normalize_pypi_name,
    pep440_key,
    semver_key,
    sort_versions,
)


def ordered(eco, versions):
    for a, b in zip(versions, versions[1:], strict=False):
        assert compare(eco, a, b) < 0, f"{a} should sort before {b}"


def test_semver_ordering_follows_spec():
    ordered(
        "npm",
        [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.10.0",
            "2.0.0",
        ],
    )


def test_semver_ignores_build_metadata_and_v_prefix():
    assert compare("npm", "1.2.3+build.5", "1.2.3") == 0
    assert compare("Go", "v1.2.3", "1.2.3") == 0


def test_semver_partial_versions_are_padded():
    assert compare("npm", "1.2", "1.2.0") == 0
    assert compare("npm", "4", "4.0.1") < 0


def test_go_pseudo_versions_sort_before_release():
    ordered("Go", ["v0.0.0-20201216223049-8b5274cf687f", "v0.0.0-20210226172049-e18ecbb05110", "v0.1.0"])
    assert compare("Go", "v3.2.0+incompatible", "v3.2.1") < 0


def test_pep440_ordering():
    ordered(
        "PyPI",
        [
            "1.0.dev0",
            "1.0a1",
            "1.0a2.dev1",
            "1.0a2",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0.post1.dev0",
            "1.0.post1",
            "1.0.1",
            "1.1",
            "1!0.5",
        ],
    )


def test_pep440_normalisation():
    assert pep440_key("1.0") == pep440_key("1.0.0")
    assert pep440_key("1.0RC1") == pep440_key("1.0rc1")
    assert pep440_key("1.0-1") == pep440_key("1.0.post1")
    assert pep440_key("1.0alpha") == pep440_key("1.0a0")
    assert compare("PyPI", "1.0+local.1", "1.0") > 0


def test_invalid_versions_raise_and_are_dropped_when_sorting():
    with pytest.raises(InvalidVersion):
        semver_key("not-a-version")
    with pytest.raises(InvalidVersion):
        pep440_key("latest")
    assert sort_versions("PyPI", ["2.0", "junk", "1.10", "1.9"]) == ["1.9", "1.10", "2.0"]


def test_unknown_ecosystem():
    with pytest.raises(ValueError):
        compare("Maven", "1", "2")


@pytest.mark.parametrize(
    "raw,expected", [("PyYAML", "pyyaml"), ("zope.interface", "zope-interface"), ("Foo__Bar", "foo-bar")]
)
def test_normalize_pypi_name(raw, expected):
    assert normalize_pypi_name(raw) == expected
