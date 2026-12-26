"""End to end tests against a throwaway local server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from websec_audit.cli import main
from websec_audit.fetch import normalise_url
from websec_audit.models import Finding, Severity, Snapshot
from websec_audit.report import to_text


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/old":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Set-Cookie", "sessionid=1")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_json_report_follows_redirects(server, capsys):
    assert main([f"{server}/old", "-f", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["redirects"] == [f"{server}/"]
    assert {"TLS-001", "INF-001", "INF-002", "CKE-002"} <= {f["rule_id"] for f in report["findings"]}


def test_error_pages_are_still_audited(server, capsys):
    assert main([f"{server}/missing", "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == 404


def test_fail_on_sets_the_exit_code(server):
    assert main([server, "--fail-on", "high"]) == 1


def test_sarif_is_written_to_a_file(server, tmp_path):
    out = tmp_path / "report.sarif"
    main([server, "-f", "sarif", "-o", str(out)])
    run = json.loads(out.read_text())["runs"][0]
    known = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert run["results"] and all(r["ruleId"] in known for r in run["results"])


def test_markdown_and_text(server, capsys):
    main([server, "-f", "markdown"])
    assert "| High | TLS-001 |" in capsys.readouterr().out
    main([server])
    assert "TLS-001" in capsys.readouterr().out


def test_unreachable_target(capsys):
    assert main(["http://127.0.0.1:1", "--timeout", "1"]) == 2
    assert "error" in capsys.readouterr().err


def test_normalise_url():
    assert normalise_url("example.test") == "https://example.test/"
    with pytest.raises(ValueError):
        normalise_url("file:///etc/passwd")


def test_terminal_escapes_are_removed():
    finding = Finding("X-1", "t", Severity.LOW, "Server: \x1b[2J1.0", "fix")
    assert "\x1b" not in to_text(Snapshot("https://example.test/", 200), [finding])
