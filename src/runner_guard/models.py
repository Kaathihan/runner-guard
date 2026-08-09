"""Data models for runner-guard policies, telemetry events, and audit reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class EgressPolicy:
    """Network egress policy controlling allowed domains and ports."""

    enabled: bool = True
    allowed_domains: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=lambda: [80, 443])
    blocked_domains: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SecretsPolicy:
    """Environment variable scrubbing and sensitive filesystem path policy."""

    scrub_env_patterns: list[str] = field(default_factory=list)
    allow_env_vars: list[str] = field(default_factory=list)
    blocked_paths: list[str] = field(default_factory=list)


@dataclass(slots=True)
class LimitsPolicy:
    """Execution limits for sandboxed build processes."""

    max_duration_seconds: float = 300.0
    max_child_processes: int = 64


@dataclass(slots=True)
class Policy:
    """Top-level declarative policy for runner-guard."""

    version: str = "1.0"
    mode: str = "enforce"
    egress: EgressPolicy = field(default_factory=EgressPolicy)
    secrets: SecretsPolicy = field(default_factory=SecretsPolicy)
    limits: LimitsPolicy = field(default_factory=LimitsPolicy)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the policy to a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class EgressEvent:
    """Single outbound HTTP/HTTPS request or tunnel intercepted by the proxy."""

    timestamp: str
    method: str
    host: str
    port: int
    url: str
    action: str  # "allowed" | "blocked" | "audit_flagged"
    reason: str


@dataclass(slots=True)
class EnvScrubEvent:
    """Record of an environment variable scrubbed from the child process."""

    var_name: str
    reason: str


@dataclass(slots=True)
class FileChangeEvent:
    """Record of a workspace or sensitive-path filesystem change."""

    path: str
    change_type: str  # "created" | "modified" | "deleted" | "accessed"
    category: str  # "workspace" | "sensitive_path"
    details: str


@dataclass(slots=True)
class Violation:
    """Policy violation detected during sandboxed execution."""

    category: str  # "egress" | "sensitive_access" | "workspace_drop" | "resource_limit"
    severity: str  # "high" | "medium" | "low"
    message: str
    enforced: bool


@dataclass(slots=True)
class AuditReport:
    """Complete supply-chain audit report for a sandboxed build step."""

    command: list[str]
    mode: str
    policy_path: str
    started_at: str
    finished_at: str
    duration_seconds: float
    command_exit_code: int
    final_exit_code: int
    proxy_address: str | None
    scrubbed_env_vars: list[EnvScrubEvent] = field(default_factory=list)
    egress_events: list[EgressEvent] = field(default_factory=list)
    file_events: list[FileChangeEvent] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    max_observed_children: int = 0
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the audit report to a JSON-compatible dictionary."""
        return asdict(self)
