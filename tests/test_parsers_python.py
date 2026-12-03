import json

from conftest import write
from depvuln.parsers import parse_file


def by_name(result):
    return {p.name: p for p in result.packages}


def test_pip_compile_output(demo_dir):
    res = parse_file(demo_dir / "api" / "requirements.txt", "api/requirements.txt")
    pk = by_name(res)
    assert len(pk) == 12 and not res.warnings
    assert pk["django"].direct is True
    assert pk["sqlparse"].direct is False
    assert pk["sqlparse"].paths == (("django@3.2.4", "sqlparse@0.4.1"),)
    assert pk["pyyaml"].purl == "pkg:pypi/pyyaml@5.3.1"


def test_requirements_syntax(tmp_path):
    write(tmp_path / "base.txt", "six==1.15.0\n")
    text = """\
# comment
-r base.txt
--index-url https://pypi.org/simple
Django==3.2.4 ; python_version >= "3.8"
requests[socks]==2.25.1 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
zope.interface===5.4.0  # trailing comment
flask>=2.0
git+https://github.com/u/r.git#egg=r
pkg @ https://example.com/pkg.whl
./local-dir
-e .
"""
    res = parse_file(write(tmp_path / "requirements.txt", text))
    pk = by_name(res)
    assert {n: p.version for n, p in pk.items()} == {
        "six": "1.15.0",
        "django": "3.2.4",
        "requests": "2.25.1",
        "zope-interface": "5.4.0",
    }
    assert all(p.direct is None for p in res.packages)  # no pip-compile annotations
    assert len(res.warnings) == 1 and "flask>=2.0" in res.warnings[0]


def test_requirements_multiline_via_and_dev_file(tmp_path):
    text = """\
attrs==21.2.0
    # via
    #   pytest
    #   hypothesis
hypothesis==6.0.0
    # via -r requirements-dev.in
pytest==6.2.4
    # via -r requirements-dev.in
"""
    res = parse_file(write(tmp_path / "requirements-dev.txt", text))
    pk = by_name(res)
    assert pk["attrs"].direct is False and pk["pytest"].direct is True
    assert set(pk["attrs"].paths) == {("pytest@6.2.4", "attrs@21.2.0"), ("hypothesis@6.0.0", "attrs@21.2.0")}
    assert all(p.dev for p in res.packages)


def test_requirements_missing_include_and_cycles(tmp_path):
    write(tmp_path / "a" / "requirements.txt", "-r requirements-b.txt\n-r missing.txt\nx==1\n")
    write(tmp_path / "a" / "requirements-b.txt", "-r requirements.txt\ny==2\n")
    res = parse_file(tmp_path / "a" / "requirements.txt")
    assert sorted(p.name for p in res.packages) == ["x", "y"]
    assert any("missing.txt" in w for w in res.warnings)


POETRY_NEW = """\
[[package]]
name = "Django"
version = "3.2.4"
description = ""
optional = false
python-versions = ">=3.6"
groups = ["main"]

[package.dependencies]
sqlparse = ">=0.2.2"

[[package]]
name = "sqlparse"
version = "0.4.1"
optional = false
python-versions = ">=3.5"
groups = ["main"]

[[package]]
name = "pytest"
version = "6.2.4"
optional = false
python-versions = ">=3.6"
groups = ["dev"]

[[package]]
name = "mylib"
version = "0.1.0"
optional = false
python-versions = "*"
groups = ["main"]

[package.source]
type = "directory"
url = "../mylib"

[metadata]
lock-version = "2.1"
"""

PYPROJECT = """\
[tool.poetry]
name = "demo"

[tool.poetry.dependencies]
python = "^3.11"
Django = "^3.2"

[tool.poetry.group.dev.dependencies]
pytest = "^6"
"""


def test_poetry_lock(tmp_path):
    write(tmp_path / "pyproject.toml", PYPROJECT)
    res = parse_file(write(tmp_path / "poetry.lock", POETRY_NEW))
    pk = by_name(res)
    assert set(pk) == {"django", "sqlparse", "pytest"}
    assert pk["django"].direct and not pk["sqlparse"].direct
    assert pk["sqlparse"].paths == (("django@3.2.4", "sqlparse@0.4.1"),)
    assert pk["pytest"].dev and not pk["django"].dev


def test_poetry_lock_old_category_without_pyproject(tmp_path):
    text = (
        '[[package]]\nname = "black"\nversion = "21.5b0"\ncategory = "dev"\n\n'
        '[[package]]\nname = "a"\nversion = "1"\ncategory = "main"\n'
    )
    res = parse_file(write(tmp_path / "poetry.lock", text))
    pk = by_name(res)
    assert pk["black"].dev and not pk["a"].dev and pk["a"].direct is None


UV_LOCK = """\
version = 1
requires-python = ">=3.11"

[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "requests"
version = "2.25.1"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "1.26.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "iniconfig" }]

[[package]]
name = "iniconfig"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
"""


def test_uv_lock(tmp_path):
    res = parse_file(write(tmp_path / "uv.lock", UV_LOCK))
    pk = by_name(res)
    assert set(pk) == {"requests", "urllib3", "pytest", "iniconfig"}
    assert pk["requests"].direct and not pk["urllib3"].direct
    assert pk["urllib3"].paths == (("requests@2.25.1", "urllib3@1.26.4"),)
    assert pk["pytest"].dev and pk["iniconfig"].dev
    assert not pk["requests"].dev and not pk["urllib3"].dev


def test_pipfile_lock(tmp_path):
    write(tmp_path / "Pipfile", '[packages]\nrequests = "*"\n\n[dev-packages]\npytest = "*"\n')
    lock = {
        "_meta": {},
        "default": {
            "requests": {"version": "==2.25.1"},
            "urllib3": {"version": "==1.26.4"},
            "mylib": {"editable": True, "path": "."},
        },
        "develop": {"pytest": {"version": "==6.2.4"}},
    }
    res = parse_file(write(tmp_path / "Pipfile.lock", json.dumps(lock)))
    pk = by_name(res)
    assert set(pk) == {"requests", "urllib3", "pytest"}
    assert pk["requests"].direct and pk["urllib3"].direct is False
    assert pk["pytest"].dev
