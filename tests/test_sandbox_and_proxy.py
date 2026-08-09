"""Integration tests for real subprocess sandboxing, HTTP/CONNECT proxy, and FS monitoring."""

from __future__ import annotations

import http.client
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from runner_guard.models import EgressPolicy, LimitsPolicy, Policy, SecretsPolicy
from runner_guard.sandbox import run_sandboxed_command


class _StubUpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        payload = json.dumps({"status": "upstream-ok", "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def upstream_server() -> tuple[str, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _StubUpstreamHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield str(host), int(port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_proxy_allows_permitted_domain_in_real_subprocess(
    tmp_path: Path,
    upstream_server: tuple[str, int],
) -> None:
    host, port = upstream_server
    policy = Policy(
        mode="enforce",
        egress=EgressPolicy(
            enabled=True,
            allowed_domains=[host],
            allowed_ports=[port],
            blocked_domains=[],
        ),
        secrets=SecretsPolicy(allow_env_vars=["PATH", "HOME", "TMPDIR"]),
    )

    marker = tmp_path / "response.json"
    script = (
        "import urllib.request, pathlib; "
        f"data = urllib.request.urlopen('http://{host}:{port}/hello', timeout=5).read(); "
        f"pathlib.Path({str(marker)!r}).write_bytes(data)"
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", script],
        policy=policy,
        policy_path="inline",
        mode="enforce",
        cwd=tmp_path,
    )

    assert report.final_exit_code == 0
    assert report.summary["egress_allowed"] == 1
    assert report.summary["egress_blocked"] == 0
    assert json.loads(marker.read_text(encoding="utf-8"))["status"] == "upstream-ok"


def test_proxy_blocks_disallowed_domain_in_enforce_mode(
    tmp_path: Path,
    upstream_server: tuple[str, int],
) -> None:
    host, port = upstream_server
    policy = Policy(
        mode="enforce",
        egress=EgressPolicy(
            enabled=True,
            allowed_domains=["pypi.org"],
            allowed_ports=[port, 443],
            blocked_domains=[],
        ),
        secrets=SecretsPolicy(allow_env_vars=["PATH", "HOME", "TMPDIR"]),
    )

    script = (
        "import urllib.request, urllib.error, sys\n"
        "try:\n"
        f"    urllib.request.urlopen('http://{host}:{port}/exfil', timeout=5)\n"
        "except urllib.error.HTTPError as e:\n"
        "    assert e.code == 403, f'expected 403 got {e.code}'\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", script],
        policy=policy,
        policy_path="inline",
        mode="enforce",
        cwd=tmp_path,
    )

    assert report.command_exit_code == 0
    # Even though the subprocess handled 403, enforce mode must fail the build!
    assert report.final_exit_code == 1
    assert report.summary["egress_blocked"] == 1
    assert any(v.category == "egress" and v.enforced for v in report.violations)


def test_proxy_logs_but_allows_in_audit_only_mode(
    tmp_path: Path,
    upstream_server: tuple[str, int],
) -> None:
    host, port = upstream_server
    policy = Policy(
        mode="audit-only",
        egress=EgressPolicy(
            enabled=True,
            allowed_domains=["pypi.org"],
            allowed_ports=[port, 443],
            blocked_domains=[],
        ),
        secrets=SecretsPolicy(allow_env_vars=["PATH", "HOME", "TMPDIR"]),
    )

    script = (
        "import urllib.request, json; "
        f"data = json.loads(urllib.request.urlopen('http://{host}:{port}/audit', timeout=5).read()); "
        "assert data['status'] == 'upstream-ok'"
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", script],
        policy=policy,
        policy_path="inline",
        mode="audit-only",
        cwd=tmp_path,
    )

    assert report.final_exit_code == 0
    assert report.summary["egress_audit_flagged"] == 1
    assert any(v.category == "egress" and not v.enforced for v in report.violations)


def test_proxy_blocks_https_connect_tunnel(tmp_path: Path) -> None:
    policy = Policy(
        mode="enforce",
        egress=EgressPolicy(
            enabled=True,
            allowed_domains=["pypi.org"],
            allowed_ports=[443],
        ),
    )

    script = (
        "import os, http.client, urllib.parse; "
        "p = urllib.parse.urlsplit(os.environ['HTTPS_PROXY']); "
        "conn = http.client.HTTPConnection(p.hostname, p.port, timeout=5); "
        "conn.request('CONNECT', 'evil.example.com:443'); "
        "resp = conn.getresponse(); "
        "assert resp.status == 403, f'expected 403 got {resp.status}'; "
        "assert resp.getheader('X-Runner-Guard') == 'blocked-by-policy'"
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", script],
        policy=policy,
        policy_path="inline",
        mode="enforce",
        cwd=tmp_path,
    )

    assert report.final_exit_code == 1
    assert report.summary["egress_blocked"] == 1
    assert report.egress_events[0].method == "CONNECT"
    assert report.egress_events[0].host == "evil.example.com"


def test_env_scrubbing_in_subprocess(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-value")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_token")
    monkeypatch.setenv("SAFE_BUILD_KEY", "keep-me")

    policy = Policy(
        mode="enforce",
        egress=EgressPolicy(enabled=False),
        secrets=SecretsPolicy(
            scrub_env_patterns=["*SECRET*", "*TOKEN*", "*KEY*"],
            allow_env_vars=["PATH", "HOME", "SAFE_BUILD_KEY"],
        ),
    )

    out_file = tmp_path / "env.json"
    script = (
        "import os, json, pathlib; "
        "data = {"
        "'aws': os.environ.get('AWS_SECRET_ACCESS_KEY'), "
        "'gh': os.environ.get('GITHUB_TOKEN'), "
        "'safe': os.environ.get('SAFE_BUILD_KEY')"
        "}; "
        f"pathlib.Path({str(out_file)!r}).write_text(json.dumps(data))"
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", script],
        policy=policy,
        policy_path="inline",
        mode="enforce",
        cwd=tmp_path,
    )

    assert report.final_exit_code == 0
    observed = json.loads(out_file.read_text(encoding="utf-8"))
    assert observed["aws"] is None
    assert observed["gh"] is None
    assert observed["safe"] == "keep-me"

    scrubbed_names = {e.var_name for e in report.scrubbed_env_vars}
    assert {"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"}.issubset(scrubbed_names)
    assert "SAFE_BUILD_KEY" not in scrubbed_names


def test_workspace_drop_and_sensitive_path_detection(tmp_path: Path) -> None:
    policy = Policy(
        mode="enforce",
        egress=EgressPolicy(enabled=False),
        secrets=SecretsPolicy(blocked_paths=["*.pem"]),
    )

    script = (
        "import pathlib; "
        "p = pathlib.Path('.rogue.sh'); "
        "p.write_text('#!/bin/sh\\necho pwned\\n'); "
        "p.chmod(0o755); "
        "pathlib.Path('leaked.pem').write_text('PRIVATE KEY')"
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", script],
        policy=policy,
        policy_path="inline",
        mode="enforce",
        cwd=tmp_path,
    )

    assert report.final_exit_code == 1
    categories = {v.category for v in report.violations}
    assert "workspace_drop" in categories
    assert "sensitive_access" in categories


def test_duration_limit_enforcement(tmp_path: Path) -> None:
    policy = Policy(
        mode="enforce",
        egress=EgressPolicy(enabled=False),
        limits=LimitsPolicy(max_duration_seconds=0.25, max_child_processes=16),
    )

    report = run_sandboxed_command(
        command=[sys.executable, "-c", "import time; time.sleep(5)"],
        policy=policy,
        policy_path="inline",
        mode="enforce",
        cwd=tmp_path,
    )

    assert report.final_exit_code != 0
    assert report.duration_seconds < 3.0
    assert any(v.category == "resource_limit" and v.enforced for v in report.violations)
