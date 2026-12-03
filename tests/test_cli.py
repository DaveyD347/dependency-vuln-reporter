import json
import os
import subprocess
import sys

from conftest import ROOT, write
from depvuln.cli import main


def run(args, capsys):
    code = main([str(a) for a in args])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_scan_writes_all_formats(tmp_path, demo_dir, osv_dir, capsys):
    code, out, _ = run(
        [
            "scan",
            demo_dir,
            "--offline",
            osv_dir,
            "--html",
            tmp_path / "r.html",
            "--json",
            tmp_path / "out" / "r.json",
            "--md",
            tmp_path / "r.md",
            "--sarif",
            tmp_path / "r.sarif",
            "--title",
            "Demo",
        ],
        capsys,
    )
    assert code == 0
    assert "Scanned 33 packages in 3 lockfile(s)" in out
    assert "<title>Demo</title>" in (tmp_path / "r.html").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "out" / "r.json").read_text(encoding="utf-8"))["summary"]["findings"] > 0
    assert (tmp_path / "r.md").read_text(encoding="utf-8").startswith("# Demo")
    assert json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_default_output_and_fail_on(tmp_path, demo_dir, osv_dir, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(["scan", demo_dir, "--offline", osv_dir, "--fail-on", "critical"], capsys)
    assert code == 1
    assert (tmp_path / "depvuln-report.html").is_file()
    assert "html report: depvuln-report.html" in out
    code, _, _ = run(["scan", demo_dir / "worker", "--offline", osv_dir, "--fail-on", "critical", "-q"], capsys)
    assert code == 0  # jwt-go and gin advisories are high at most
    code, _, _ = run(["scan", demo_dir / "worker", "--offline", osv_dir, "--fail-on", "high", "-q"], capsys)
    assert code == 1


def test_ignore_file_suppresses_finding(tmp_path, demo_dir, osv_dir, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(
        tmp_path / ".depvuln-ignore.toml",
        '[[ignore]]\nid = "GHSA-xvch-5gv4-984h"\nreason = "dev-only CLI parsing"\n',
    )
    lock = demo_dir / "web" / "package-lock.json"
    code, _, _ = run(["scan", lock, "--offline", osv_dir, "--json", tmp_path / "r.json", "-q"], capsys)
    doc = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    minimist = next(f for f in doc["findings"] if f["package"]["name"] == "minimist")
    assert minimist["ignored"] and minimist["ignore_reason"] == "dev-only CLI parsing"
    assert doc["summary"]["ignored"] == 1


def test_bad_ignore_file(tmp_path, demo_dir, osv_dir, capsys):
    bad = write(tmp_path / "bad.toml", "[[ignore]]\n")
    code, _, err = run(["scan", demo_dir, "--offline", osv_dir, "--ignore-file", bad], capsys)
    assert code == 2 and "ignore file" in err


def test_missing_offline_data(tmp_path, demo_dir, capsys):
    code, _, err = run(["scan", demo_dir, "--offline", tmp_path, "--html", tmp_path / "x.html"], capsys)
    assert code == 2 and "no offline OSV data" in err


def test_no_lockfiles(tmp_path, osv_dir, capsys):
    code, out, err = run(["scan", tmp_path, "--offline", osv_dir, "--html", tmp_path / "x.html"], capsys)
    assert code == 0 and "no supported lockfiles" in err


def test_list_command(demo_dir, capsys, tmp_path):
    code, out, _ = run(["list", demo_dir], capsys)
    assert code == 0
    assert "web/package-lock.json\tnpm\tlodash\t4.17.15\tdirect" in out
    assert "web/package-lock.json\tnpm\tminimist\t1.2.5\tdirect,dev" in out
    code, _, _ = run(["list", tmp_path], capsys)
    assert code == 2


def test_module_entry_point_version():
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    out = subprocess.run(
        [sys.executable, "-m", "depvuln", "--version"], capture_output=True, text=True, env=env, check=True
    )
    assert out.stdout.strip().startswith("depvuln ")
