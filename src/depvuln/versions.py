"""Version ordering for the ecosystems we support.

OSV ranges are lists of events ("introduced", "fixed", ...) that only make sense
with the ecosystem's own version ordering, so each ecosystem gets a sort key:

* npm and Go use Semantic Versioning 2.0 (Go versions carry a leading "v" and
  pseudo-versions such as v0.0.0-20210226172049-e18ecbb05110 are ordinary
  SemVer pre-releases).
* PyPI uses PEP 440 (epochs, pre/post/dev releases, local versions).
"""

from __future__ import annotations

import re
from functools import cmp_to_key

from .model import GO, NPM, PYPI


class InvalidVersion(ValueError):
    pass


# --------------------------------------------------------------------------- SemVer

_SEMVER = re.compile(
    r"^v?(?P<major>0|[1-9]\d*|\d+)"
    r"(?:\.(?P<minor>\d+))?"
    r"(?:\.(?P<patch>\d+))?"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?"
    r"(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)


def _semver_tuple(version: str) -> tuple:
    m = _SEMVER.match(version.strip())
    if not m:
        raise InvalidVersion(version)
    core = (int(m["major"]), int(m["minor"] or 0), int(m["patch"] or 0))
    pre = m["pre"]
    if pre is None:
        # A release sorts after every pre-release of the same core version.
        return (core, 1, ())
    ids = []
    for part in pre.split("."):
        # Numeric identifiers sort before alphanumeric ones and compare numerically.
        ids.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return (core, 0, tuple(ids))


def semver_key(version: str) -> tuple:
    return _semver_tuple(version)


# --------------------------------------------------------------------------- PEP 440

_PEP440 = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?
    (?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)

_PRE_NORMAL = {"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"}
_PRE_RANK = {"a": 0, "b": 1, "rc": 2}
_INF = float("inf")
_NEG_INF = float("-inf")


def pep440_key(version: str) -> tuple:
    m = _PEP440.match(version)
    if not m:
        raise InvalidVersion(version)
    epoch = int(m["epoch"] or 0)
    release = [int(x) for x in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    release_t = tuple(release)

    pre = None
    if m["pre_l"]:
        pre = (_PRE_RANK[_PRE_NORMAL[m["pre_l"].lower()]], int(m["pre_n"] or 0))
    post = None
    if m["post_n1"] is not None:
        post = int(m["post_n1"])
    elif m["post_l"]:
        post = int(m["post_n2"] or 0)
    dev = int(m["dev_n"] or 0) if m["dev_l"] else None

    # Ordering rules from PEP 440 / packaging.version._cmpkey:
    # X.dev0 < X.a1 < X.a1.post1 < X.rc1 < X < X.post1.dev0 < X.post1
    if pre is None and post is None and dev is not None:
        pre_k: tuple = (_NEG_INF, 0)
    elif pre is None:
        pre_k = (_INF, 0)
    else:
        pre_k = pre
    post_k: tuple = (_NEG_INF,) if post is None else (post,)
    dev_k: tuple = (_INF,) if dev is None else (dev,)

    if m["local"]:
        local_k = tuple((1, int(p), "") if p.isdigit() else (0, 0, p.lower()) for p in re.split(r"[-_.]", m["local"]))
    else:
        local_k = ()
    return (epoch, release_t, pre_k, post_k, dev_k, local_k)


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalisation: lower case, runs of -_. become a single dash."""
    return re.sub(r"[-_.]+", "-", name).lower()


# --------------------------------------------------------------------------- dispatch


def key_for(ecosystem: str):
    if ecosystem == PYPI:
        return pep440_key
    if ecosystem in (NPM, GO):
        return semver_key
    raise ValueError(f"unsupported ecosystem: {ecosystem}")


def compare(ecosystem: str, a: str, b: str) -> int:
    k = key_for(ecosystem)
    ka, kb = k(a), k(b)
    return (ka > kb) - (ka < kb)


def sort_versions(ecosystem: str, versions: list[str]) -> list[str]:
    """Sort versions, dropping any that do not parse."""
    k = key_for(ecosystem)
    good = []
    for v in versions:
        try:
            k(v)
        except InvalidVersion:
            continue
        good.append(v)
    return sorted(good, key=cmp_to_key(lambda a, b: compare(ecosystem, a, b)))
