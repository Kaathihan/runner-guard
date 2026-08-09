"""Real-time egress proxy and filesystem/sensitive-path monitoring."""

from __future__ import annotations

import glob
import http.client
import json
import os
import select
import socket
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from runner_guard.models import EgressEvent, EgressPolicy, FileChangeEvent, Violation
from runner_guard.policy import is_egress_allowed

_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

_IGNORED_WORKSPACE_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache"}
_SUSPICIOUS_DROP_SUFFIXES = {".sh", ".bash", ".zsh", ".so", ".dylib", ".dll", ".exe"}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Parse 'host:port' or '[ipv6]:port' into (host, port)."""
    authority = authority.strip()
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket != -1:
            host = authority[1:end_bracket]
            rest = authority[end_bracket + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if ":" in authority:
        host_part, port_part = authority.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return authority, default_port


class EgressProxyServer:
    """Local HTTP/HTTPS CONNECT proxy that intercepts and enforces egress policy."""

    def __init__(self, egress_policy: EgressPolicy, mode: str = "enforce") -> None:
        self.egress_policy = egress_policy
        self.mode = mode
        self._lock = threading.Lock()
        self._events: list[EgressEvent] = []
        self._violations: list[Violation] = []
        self._server = self._create_server()
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        """Return the (host, port) tuple the proxy is listening on."""
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    @property
    def url(self) -> str:
        """Return the HTTP proxy URL (e.g. http://127.0.0.1:54321)."""
        host, port = self.address
        return f"http://{host}:{port}"

    @property
    def events(self) -> list[EgressEvent]:
        """Return a snapshot of recorded egress events."""
        with self._lock:
            return list(self._events)

    @property
    def violations(self) -> list[Violation]:
        """Return a snapshot of recorded egress violations."""
        with self._lock:
            return list(self._violations)

    def _record_event(self, event: EgressEvent, violation: Violation | None = None) -> None:
        with self._lock:
            self._events.append(event)
            if violation is not None:
                self._violations.append(violation)

    def _evaluate(self, method: str, host: str, port: int, url: str) -> tuple[bool, str]:
        allowed, reason = is_egress_allowed(self.egress_policy, host, port)
        if allowed:
            self._record_event(
                EgressEvent(
                    timestamp=_utc_now_iso(),
                    method=method,
                    host=host,
                    port=port,
                    url=url,
                    action="allowed",
                    reason=reason,
                )
            )
            return True, reason

        enforced = self.mode == "enforce"
        action = "blocked" if enforced else "audit_flagged"
        self._record_event(
            EgressEvent(
                timestamp=_utc_now_iso(),
                method=method,
                host=host,
                port=port,
                url=url,
                action=action,
                reason=reason,
            ),
            Violation(
                category="egress",
                severity="high",
                message=f"Egress {action} for {method} {host}:{port} ({reason})",
                enforced=enforced,
            ),
        )
        return (not enforced), reason

    def _create_server(self) -> ThreadingHTTPServer:
        proxy = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_CONNECT(self) -> None:  # noqa: N802
                host, port = _parse_host_port(self.path, 443)
                permitted, reason = proxy._evaluate("CONNECT", host, port, self.path)
                if not permitted:
                    body = json.dumps(
                        {
                            "error": "Blocked by runner-guard egress policy",
                            "host": host,
                            "port": port,
                            "reason": reason,
                        }
                    ).encode("utf-8")
                    self.send_response(403, "Forbidden")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-Runner-Guard", "blocked-by-policy")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                try:
                    upstream = socket.create_connection((host, port), timeout=15)
                except OSError as exc:
                    self.send_error(502, f"Bad Gateway: {exc}")
                    return

                self.send_response(200, "Connection Established")
                self.send_header("X-Runner-Guard", "allowed")
                self.end_headers()

                client_sock = self.connection
                client_sock.setblocking(False)
                upstream.setblocking(False)
                try:
                    sockets = [client_sock, upstream]
                    while sockets:
                        readable, _, exceptional = select.select(sockets, [], sockets, 30.0)
                        if exceptional or not readable:
                            break
                        for sock in readable:
                            other = upstream if sock is client_sock else client_sock
                            try:
                                data = sock.recv(65536)
                            except BlockingIOError:
                                continue
                            except OSError:
                                return
                            if not data:
                                return
                            other.sendall(data)
                finally:
                    upstream.close()

            def _handle_http(self) -> None:
                parsed = urlsplit(self.path)
                if parsed.netloc:
                    host, port = _parse_host_port(parsed.netloc, 80)
                    target_path = parsed.path or "/"
                    if parsed.query:
                        target_path = f"{target_path}?{parsed.query}"
                else:
                    host_header = self.headers.get("Host", "")
                    host, port = _parse_host_port(host_header, 80)
                    target_path = self.path

                permitted, reason = proxy._evaluate(self.command, host, port, self.path)
                if not permitted:
                    body = json.dumps(
                        {
                            "error": "Blocked by runner-guard egress policy",
                            "host": host,
                            "port": port,
                            "reason": reason,
                        }
                    ).encode("utf-8")
                    self.send_response(403, "Forbidden")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-Runner-Guard", "blocked-by-policy")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                content_length = int(self.headers.get("Content-Length", "0") or "0")
                req_body = self.rfile.read(content_length) if content_length > 0 else None

                fwd_headers = {
                    k: v for k, v in self.headers.items() if k.lower() not in _HOP_BY_HOP_HEADERS
                }
                fwd_headers["Connection"] = "close"

                conn = http.client.HTTPConnection(host, port, timeout=15)
                try:
                    conn.request(self.command, target_path, body=req_body, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                except Exception as exc:
                    self.send_error(502, f"Bad Gateway: {exc}")
                    return
                finally:
                    conn.close()

                self.send_response(resp.status, resp.reason)
                for key, value in resp.getheaders():
                    if key.lower() in _HOP_BY_HOP_HEADERS or key.lower() == "content-length":
                        continue
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and resp_body:
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:  # noqa: N802
                self._handle_http()

            def do_POST(self) -> None:  # noqa: N802
                self._handle_http()

            def do_PUT(self) -> None:  # noqa: N802
                self._handle_http()

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle_http()

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle_http()

            def do_PATCH(self) -> None:  # noqa: N802
                self._handle_http()

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._handle_http()

        class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        return _ReusableThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)

    def start(self) -> None:
        """Start the proxy server in a background daemon thread."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="runner-guard-egress-proxy",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Shut down the proxy server and close its socket."""
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def capture_workspace_snapshot(workspace_dir: Path) -> dict[str, tuple[int, int, int]]:
    """Capture {relative_path: (mtime_ns, size, mode)} for files in workspace_dir."""
    snapshot: dict[str, tuple[int, int, int]] = {}
    if not workspace_dir.exists():
        return snapshot

    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [d for d in dirs if d not in _IGNORED_WORKSPACE_DIRS]
        root_path = Path(root)
        for name in files:
            file_path = root_path / name
            try:
                st = file_path.lstat()
            except OSError:
                continue
            rel = str(file_path.relative_to(workspace_dir))
            snapshot[rel] = (st.st_mtime_ns, st.st_size, st.st_mode)
    return snapshot


def _expand_blocked_paths(blocked_paths: list[str], workspace_dir: Path) -> list[Path]:
    """Expand blocked path specs (tildes, directories, globs) into concrete file paths."""
    discovered: set[Path] = set()
    for raw_pattern in blocked_paths:
        expanded = os.path.expanduser(raw_pattern)
        if any(ch in expanded for ch in ("*", "?", "[")):
            # Search both absolute/home-expanded glob and workspace-relative glob
            for match in glob.glob(expanded, recursive=True):
                p = Path(match)
                if p.is_file():
                    discovered.add(p.resolve())
            ws_pattern = str(workspace_dir / "**" / raw_pattern)
            for match in glob.glob(ws_pattern, recursive=True):
                p = Path(match)
                if p.is_file():
                    discovered.add(p.resolve())
        else:
            p = Path(expanded)
            if not p.is_absolute():
                p = workspace_dir / p
            if p.is_file():
                discovered.add(p.resolve())
            elif p.is_dir():
                for child in p.rglob("*"):
                    if child.is_file():
                        discovered.add(child.resolve())
    return sorted(discovered)


def capture_sensitive_snapshot(
    blocked_paths: list[str],
    workspace_dir: Path,
) -> dict[str, tuple[int, int, int]]:
    """Capture {abs_path: (atime_ns, mtime_ns, size)} for sensitive paths."""
    snapshot: dict[str, tuple[int, int, int]] = {}
    for file_path in _expand_blocked_paths(blocked_paths, workspace_dir):
        try:
            st = file_path.lstat()
        except OSError:
            continue
        snapshot[str(file_path)] = (st.st_atime_ns, st.st_mtime_ns, st.st_size)
    return snapshot


def diff_snapshots(
    pre_ws: dict[str, tuple[int, int, int]],
    post_ws: dict[str, tuple[int, int, int]],
    pre_sens: dict[str, tuple[int, int, int]],
    post_sens: dict[str, tuple[int, int, int]],
    mode: str,
) -> tuple[list[FileChangeEvent], list[Violation]]:
    """Compare pre/post workspace and sensitive-path snapshots."""
    events: list[FileChangeEvent] = []
    violations: list[Violation] = []
    enforced = mode == "enforce"

    # Workspace diff
    for rel, (mtime_ns, size, file_mode) in sorted(post_ws.items()):
        if rel not in pre_ws:
            events.append(
                FileChangeEvent(
                    path=rel,
                    change_type="created",
                    category="workspace",
                    details=f"size={size}B mode={oct(file_mode & 0o777)}",
                )
            )
            name = Path(rel).name
            is_exec = bool(file_mode & 0o111)
            is_hidden = name.startswith(".")
            is_suspicious_ext = Path(rel).suffix.lower() in _SUSPICIOUS_DROP_SUFFIXES
            if is_exec or is_hidden or is_suspicious_ext:
                violations.append(
                    Violation(
                        category="workspace_drop",
                        severity="medium",
                        message=f"Suspicious file created in workspace: {rel} (mode={oct(file_mode & 0o777)})",
                        enforced=enforced,
                    )
                )
        elif pre_ws[rel][0] != mtime_ns or pre_ws[rel][1] != size:
            events.append(
                FileChangeEvent(
                    path=rel,
                    change_type="modified",
                    category="workspace",
                    details=f"size={pre_ws[rel][1]}B -> {size}B",
                )
            )

    for rel in sorted(pre_ws):
        if rel not in post_ws:
            events.append(
                FileChangeEvent(
                    path=rel,
                    change_type="deleted",
                    category="workspace",
                    details="file removed during execution",
                )
            )

    # Sensitive path diff
    for path_str, (atime_ns, mtime_ns, size) in sorted(post_sens.items()):
        if path_str not in pre_sens:
            events.append(
                FileChangeEvent(
                    path=path_str,
                    change_type="created",
                    category="sensitive_path",
                    details=f"new sensitive file detected (size={size}B)",
                )
            )
            violations.append(
                Violation(
                    category="sensitive_access",
                    severity="high",
                    message=f"Sensitive path created during build: {path_str}",
                    enforced=enforced,
                )
            )
        else:
            prev_atime, prev_mtime, prev_size = pre_sens[path_str]
            if mtime_ns != prev_mtime or size != prev_size:
                events.append(
                    FileChangeEvent(
                        path=path_str,
                        change_type="modified",
                        category="sensitive_path",
                        details=f"size={prev_size}B -> {size}B",
                    )
                )
                violations.append(
                    Violation(
                        category="sensitive_access",
                        severity="high",
                        message=f"Sensitive path modified during build: {path_str}",
                        enforced=enforced,
                    )
                )
            elif atime_ns > prev_atime:
                events.append(
                    FileChangeEvent(
                        path=path_str,
                        change_type="accessed",
                        category="sensitive_path",
                        details="access timestamp (atime) updated",
                    )
                )
                violations.append(
                    Violation(
                        category="sensitive_access",
                        severity="high",
                        message=f"Sensitive path accessed (read) during build: {path_str}",
                        enforced=enforced,
                    )
                )

    for path_str in sorted(pre_sens):
        if path_str not in post_sens:
            events.append(
                FileChangeEvent(
                    path=path_str,
                    change_type="deleted",
                    category="sensitive_path",
                    details="sensitive file removed during execution",
                )
            )
            violations.append(
                Violation(
                    category="sensitive_access",
                    severity="high",
                    message=f"Sensitive path deleted during build: {path_str}",
                    enforced=enforced,
                )
            )

    return events, violations
