"""Exercise the real urllib transport against a local stand-in for api.osv.dev."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import record
from depvuln.cli import main
from depvuln.osv import OsvApi, OsvError, _urllib_transport

REC = record(
    "GHSA-35jh-r3h4-6jhm",
    "npm",
    "lodash",
    [{"introduced": "0"}, {"fixed": "4.17.21"}],
    database_specific={"severity": "HIGH"},
)


class Handler(BaseHTTPRequestHandler):
    hits: list = []
    fail_first = 0

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        Handler.hits.append(("POST", self.path, self.headers.get("User-Agent")))
        if Handler.fail_first:
            Handler.fail_first -= 1
            return self._send(503, {"error": "busy"})
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        results = []
        for q in body["queries"]:
            hit = q["package"]["name"] == "lodash" and q["version"] == "4.17.15"
            results.append({"vulns": [{"id": REC["id"]}]} if hit else {})
        self._send(200, {"results": results})

    def do_GET(self):
        Handler.hits.append(("GET", self.path, self.headers.get("User-Agent")))
        if self.path.endswith(REC["id"]):
            return self._send(200, REC)
        self._send(404, {"error": "not found"})


@pytest.fixture
def server():
    Handler.hits = []
    Handler.fail_first = 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_cli_against_local_api(server, demo_dir, tmp_path, capsys):
    Handler.fail_first = 1  # one 503 is retried transparently
    code = main(
        [
            "scan",
            str(demo_dir / "web"),
            "--api-url",
            server,
            "--json",
            str(tmp_path / "r.json"),
            "--fail-on",
            "high",
        ]
    )
    assert code == 1
    doc = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert doc["data_source"] == "OSV.dev API"
    assert [f["id"] for f in doc["findings"]] == ["GHSA-35jh-r3h4-6jhm"]
    assert doc["findings"][0]["fixed_versions"] == ["4.17.21"]
    assert all(ua.startswith("dependency-vuln-reporter/") for _, _, ua in Handler.hits)
    assert [h[0] for h in Handler.hits] == ["POST", "POST", "GET"]


def test_client_errors_are_not_retried(server):
    transport = _urllib_transport(timeout=5)
    with pytest.raises(OsvError, match="HTTP 404"):
        transport("GET", f"{server}/v1/vulns/NOPE", None)
    assert len(Handler.hits) == 1


def test_unreachable_api():
    api = OsvApi("http://127.0.0.1:9", transport=_urllib_transport(timeout=1))
    from depvuln.model import Package

    with pytest.raises(OsvError, match="after retries"):
        api.lookup([Package("npm", "a", "1.0.0", "x")])
