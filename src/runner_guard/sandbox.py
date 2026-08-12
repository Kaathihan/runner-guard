"""Sandboxed subprocess execution with env scrubbing, egress proxy, and limits."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from runner_guard.models import AuditReport, EnvScrubEvent, Policy, Violation
from runner_guard.monitor import (
    EgressProxyServer,
    capture_sensitive_snapshot,
    capture_workspace_snapshot,
    diff_snapshots,
)
from runner_guard.policy import should_scrub_env


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_sanitized_env(
    base_env: Mapping[str, str],
    policy: Policy,
    proxy_url: str | None,
) -> tuple[dict[str, str], list[EnvScrubEvent]]:
    """Return a sanitized environment dict and a list of scrubbed variable events."""
    sanitized: dict[str, str] = {}
    scrubbed: list[EnvScrubEvent] = []

    for key, value in sorted(base_env.items()):
        scrub, reason = should_scrub_env(policy.secrets, key)
        if scrub:
            scrubbed.append(EnvScrubEvent(var_name=key, reason=reason))
            continue
        sanitized[key] = value

    if proxy_url:
        sanitized["HTTP_PROXY"] = proxy_url
        sanitized["HTTPS_PROXY"] = proxy_url
        sanitized["http_proxy"] = proxy_url
        sanitized["https_proxy"] = proxy_url
        sanitized.pop("NO_PROXY", None)
        sanitized.pop("no_proxy", None)

    return sanitized, scrubbed


def _count_descendants(root_pid: int) -> int:
    """Count active descendant processes of root_pid using `ps` (POSIX)."""
    try:
        proc = subprocess.run(
            ["ps", "-eo", "pid=,ppid="],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0

    if proc.returncode != 0:
        return 0

    children_by_ppid: dict[int, list[int]] = defaultdict(list)
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        children_by_ppid[ppid].append(pid)

    count = 0
    stack = list(children_by_ppid.get(root_pid, []))
    visited: set[int] = {root_pid}
    while stack:
        current = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        count += 1
        stack.extend(children_by_ppid.get(current, []))
    return count


def _terminate_process_group(pid: int) -> None:
    """Best-effort termination of a process group (POSIX and Windows)."""
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            check=False,
        )
        return
    try:
        os.killpg(pid, signal.SIGTERM)
    except OSError:
        return
    time.sleep(0.2)
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass


def run_sandboxed_command(
    command: list[str],
    policy: Policy,
    policy_path: str,
    mode: str,
    cwd: str | Path | None = None,
    use_proxy: bool = True,
) -> AuditReport:
    """Execute a command inside the runner-guard sandbox and return an AuditReport."""
    if not command:
        raise ValueError("Command must not be empty")

    work_dir = Path(cwd).resolve() if cwd else Path.cwd().resolve()
    proxy: EgressProxyServer | None = None
    proxy_url: str | None = None

    if use_proxy and policy.egress.enabled:
        proxy = EgressProxyServer(policy.egress, mode=mode)
        proxy.start()
        proxy_url = proxy.url

    sanitized_env, scrubbed_events = build_sanitized_env(os.environ, policy, proxy_url)
    pre_ws = capture_workspace_snapshot(work_dir)
    pre_sens = capture_sensitive_snapshot(policy.secrets.blocked_paths, work_dir)

    started_at = _utc_now_iso()
    start_mono = time.monotonic()

    limit_violations: list[Violation] = []
    max_observed_children = 0
    duration_exceeded = False
    child_limit_exceeded = False
    command_exit_code = 1

    try:
        proc = subprocess.Popen(
            command,
            env=sanitized_env,
            cwd=str(work_dir),
            start_new_session=True,
        )

        while proc.poll() is None:
            elapsed = time.monotonic() - start_mono
            if elapsed > policy.limits.max_duration_seconds and not duration_exceeded:
                duration_exceeded = True
                enforced = mode == "enforce"
                limit_violations.append(
                    Violation(
                        category="resource_limit",
                        severity="high",
                        message=(
                            f"Execution exceeded max_duration_seconds "
                            f"({policy.limits.max_duration_seconds}s)"
                        ),
                        enforced=enforced,
                    )
                )
                if enforced:
                    _terminate_process_group(proc.pid)
                    break

            descendants = _count_descendants(proc.pid)
            if descendants > max_observed_children:
                max_observed_children = descendants

            if descendants > policy.limits.max_child_processes and not child_limit_exceeded:
                child_limit_exceeded = True
                enforced = mode == "enforce"
                limit_violations.append(
                    Violation(
                        category="resource_limit",
                        severity="high",
                        message=(
                            f"Descendant process count ({descendants}) exceeded "
                            f"max_child_processes ({policy.limits.max_child_processes})"
                        ),
                        enforced=enforced,
                    )
                )
                if enforced:
                    _terminate_process_group(proc.pid)
                    break

            time.sleep(0.05)

        command_exit_code = proc.wait()
    finally:
        if proxy is not None:
            proxy.stop()

    finished_at = _utc_now_iso()
    duration_seconds = round(time.monotonic() - start_mono, 4)

    post_ws = capture_workspace_snapshot(work_dir)
    post_sens = capture_sensitive_snapshot(policy.secrets.blocked_paths, work_dir)
    file_events, fs_violations = diff_snapshots(pre_ws, post_ws, pre_sens, post_sens, mode=mode)

    egress_events = proxy.events if proxy is not None else []
    egress_violations = proxy.violations if proxy is not None else []

    all_violations = [*egress_violations, *fs_violations, *limit_violations]
    enforced_violations = [v for v in all_violations if v.enforced]

    final_exit_code = command_exit_code
    if mode == "enforce" and enforced_violations and final_exit_code == 0:
        final_exit_code = 1

    summary = {
        "total_violations": len(all_violations),
        "enforced_violations": len(enforced_violations),
        "egress_total": len(egress_events),
        "egress_allowed": sum(1 for e in egress_events if e.action == "allowed"),
        "egress_blocked": sum(1 for e in egress_events if e.action == "blocked"),
        "egress_audit_flagged": sum(1 for e in egress_events if e.action == "audit_flagged"),
        "scrubbed_env_count": len(scrubbed_events),
        "file_changes_count": len(file_events),
    }

    return AuditReport(
        command=list(command),
        mode=mode,
        policy_path=policy_path,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration_seconds,
        command_exit_code=command_exit_code,
        final_exit_code=final_exit_code,
        proxy_address=proxy_url,
        scrubbed_env_vars=scrubbed_events,
        egress_events=egress_events,
        file_events=file_events,
        violations=all_violations,
        max_observed_children=max_observed_children,
        summary=summary,
    )
