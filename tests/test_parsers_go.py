from conftest import write
from depvuln.parsers import discover, parse_file

GO_MOD = """\
module example.com/app

go 1.21

require github.com/single/line v1.0.0

require (
	github.com/a/a v1.2.3
	github.com/b/b v0.0.0-20210226172049-e18ecbb05110 // indirect
	github.com/c/c v2.0.0+incompatible
	github.com/local/mod v1.0.0
)

replace github.com/a/a => github.com/fork/a v1.2.4

replace (
	github.com/c/c v2.0.0+incompatible => github.com/c/c v2.0.1+incompatible
	github.com/local/mod => ../mod
)

exclude github.com/x/x v1.0.0
"""


def test_go_mod(tmp_path):
    res = parse_file(write(tmp_path / "go.mod", GO_MOD))
    got = {p.name: (p.version, p.direct) for p in res.packages}
    assert got == {
        "github.com/single/line": ("v1.0.0", True),
        "github.com/fork/a": ("v1.2.4", True),
        "github.com/b/b": ("v0.0.0-20210226172049-e18ecbb05110", False),
        "github.com/c/c": ("v2.0.1+incompatible", True),
        "stdlib": ("1.21.0", True),
    }
    assert any("../mod" in w for w in res.warnings)
    assert next(p for p in res.packages if p.name == "github.com/fork/a").purl == "pkg:golang/github.com/fork/a@v1.2.4"


def test_go_mod_toolchain_wins(demo_dir):
    res = parse_file(demo_dir / "worker" / "go.mod")
    std = next(p for p in res.packages if p.name == "stdlib")
    assert std.version == "1.26.2"


def test_go_sum_keeps_highest_version(tmp_path):
    text = """\
github.com/a/a v1.0.0 h1:x=
github.com/a/a v1.0.0/go.mod h1:y=
github.com/a/a v1.2.0/go.mod h1:z=
github.com/b/b v0.1.0 h1:w=
bad line
"""
    res = parse_file(write(tmp_path / "go.sum", text))
    assert [(p.name, p.version) for p in res.packages] == [("github.com/a/a", "v1.2.0"), ("github.com/b/b", "v0.1.0")]


def test_discover(tmp_path):
    write(tmp_path / "go.mod", "module x\n")
    write(tmp_path / "go.sum", "")
    write(tmp_path / "only-sum" / "go.sum", "")
    write(tmp_path / "web" / "package-lock.json", "{}")
    write(tmp_path / "web" / "node_modules" / "dep" / "package-lock.json", "{}")
    write(tmp_path / "py" / "requirements-dev.txt", "")
    write(tmp_path / "py" / "notes.txt", "")
    write(tmp_path / "legacy" / "poetry.lock", "")
    found = [p.relative_to(tmp_path).as_posix() for p in discover(tmp_path, exclude=["legacy/*"])]
    assert found == ["go.mod", "only-sum/go.sum", "py/requirements-dev.txt", "web/package-lock.json"]
    assert discover(tmp_path / "go.mod") == [tmp_path / "go.mod"]
