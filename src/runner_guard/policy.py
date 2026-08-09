"""Declarative policy loading, validation, and evaluation for runner-guard."""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any

from runner_guard.models import EgressPolicy, LimitsPolicy, Policy, SecretsPolicy

VALID_MODES = {"enforce", "audit-only"}


class PolicyError(ValueError):
    """Raised when a policy file is missing, malformed, or invalid."""


def default_policy() -> Policy:
    """Return a default CI/CD egress and secret-access policy."""
    return Policy(
        version="1.0",
        mode="enforce",
        egress=EgressPolicy(
            enabled=True,
            allowed_domains=[
                "pypi.org",
                "*.pypi.org",
                "files.pythonhosted.org",
                "registry.npmjs.org",
                "github.com",
                "*.github.com",
            ],
            allowed_ports=[80, 443],
            blocked_domains=[],
        ),
        secrets=SecretsPolicy(
            scrub_env_patterns=[
                "*SECRET*",
                "*TOKEN*",
                "*KEY*",
                "*PASSWORD*",
                "*CREDENTIAL*",
                "AWS_*",
                "NPM_TOKEN",
                "PYPI_TOKEN",
                "DOCKER_*",
            ],
            allow_env_vars=[
                "PATH",
                "HOME",
                "USER",
                "SHELL",
                "TERM",
                "LANG",
                "LC_*",
                "CI",
                "TMPDIR",
                "TEMP",
                "TMP",
                "PYTHONPATH",
                "VIRTUAL_ENV",
            ],
            blocked_paths=[
                "~/.ssh",
                "~/.aws",
                "~/.gnupg",
                "~/.kube",
                "~/.npmrc",
                "~/.pypirc",
                "*.pem",
                "*.key",
                "*.p12",
            ],
        ),
        limits=LimitsPolicy(
            max_duration_seconds=300.0,
            max_child_processes=64,
        ),
    )


def save_policy(policy: Policy, path: str | Path) -> Path:
    """Write a policy to a JSON file, creating parent directories if needed."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(policy.to_dict(), indent=2) + "\n", encoding="utf-8")
    return target


def _require_str_list(data: dict[str, Any], key: str, default: list[str]) -> list[str]:
    val = data.get(key, default)
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise PolicyError(f"Policy field '{key}' must be a list of strings")
    return list(val)


def _require_int_list(data: dict[str, Any], key: str, default: list[int]) -> list[int]:
    val = data.get(key, default)
    if not isinstance(val, list) or not all(
        isinstance(item, int) and not isinstance(item, bool) for item in val
    ):
        raise PolicyError(f"Policy field '{key}' must be a list of integers")
    return list(val)


def load_policy(path: str | Path) -> Policy:
    """Load and validate a declarative policy from a JSON file."""
    target = Path(path)
    if not target.is_file():
        raise PolicyError(f"Policy file not found: {target}")

    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"Invalid JSON in policy file {target}: {exc}") from exc

    if not isinstance(raw, dict):
        raise PolicyError("Policy root must be a JSON object")

    version = str(raw.get("version", "1.0"))
    mode = raw.get("mode", "enforce")
    if mode not in VALID_MODES:
        raise PolicyError(f"Invalid policy mode '{mode}'; expected one of {sorted(VALID_MODES)}")

    egress_raw = raw.get("egress", {})
    if not isinstance(egress_raw, dict):
        raise PolicyError("Policy 'egress' section must be a JSON object")
    egress_enabled = egress_raw.get("enabled", True)
    if not isinstance(egress_enabled, bool):
        raise PolicyError("Policy 'egress.enabled' must be a boolean")

    egress = EgressPolicy(
        enabled=egress_enabled,
        allowed_domains=_require_str_list(egress_raw, "allowed_domains", []),
        allowed_ports=_require_int_list(egress_raw, "allowed_ports", [80, 443]),
        blocked_domains=_require_str_list(egress_raw, "blocked_domains", []),
    )

    secrets_raw = raw.get("secrets", {})
    if not isinstance(secrets_raw, dict):
        raise PolicyError("Policy 'secrets' section must be a JSON object")
    secrets = SecretsPolicy(
        scrub_env_patterns=_require_str_list(secrets_raw, "scrub_env_patterns", []),
        allow_env_vars=_require_str_list(secrets_raw, "allow_env_vars", []),
        blocked_paths=_require_str_list(secrets_raw, "blocked_paths", []),
    )

    limits_raw = raw.get("limits", {})
    if not isinstance(limits_raw, dict):
        raise PolicyError("Policy 'limits' section must be a JSON object")
    max_duration = limits_raw.get("max_duration_seconds", 300.0)
    max_children = limits_raw.get("max_child_processes", 64)
    if not isinstance(max_duration, (int, float)) or isinstance(max_duration, bool) or max_duration <= 0:
        raise PolicyError("Policy 'limits.max_duration_seconds' must be a positive number")
    if not isinstance(max_children, int) or isinstance(max_children, bool) or max_children <= 0:
        raise PolicyError("Policy 'limits.max_child_processes' must be a positive integer")

    limits = LimitsPolicy(
        max_duration_seconds=float(max_duration),
        max_child_processes=max_children,
    )

    return Policy(
        version=version,
        mode=mode,
        egress=egress,
        secrets=secrets,
        limits=limits,
    )


def match_domain(host: str, pattern: str) -> bool:
    """Match a hostname against an exact domain or wildcard (*.domain.tld) pattern."""
    clean_host = host.strip().lower().rstrip(".")
    clean_pattern = pattern.strip().lower().rstrip(".")
    if not clean_host or not clean_pattern:
        return False
    if clean_pattern == "*":
        return True
    if clean_pattern.startswith("*."):
        suffix = clean_pattern[1:]  # ".example.com"
        return clean_host.endswith(suffix) and len(clean_host) > len(suffix)
    return clean_host == clean_pattern


def is_egress_allowed(egress: EgressPolicy, host: str, port: int) -> tuple[bool, str]:
    """Determine whether an outbound connection to (host, port) is permitted."""
    if egress.allowed_ports and port not in egress.allowed_ports:
        return False, f"port {port} is not in allowed_ports {egress.allowed_ports}"

    for blocked in egress.blocked_domains:
        if match_domain(host, blocked):
            return False, f"host '{host}' matched blocked_domains pattern '{blocked}'"

    for allowed in egress.allowed_domains:
        if match_domain(host, allowed):
            return True, f"host '{host}' matched allowed_domains pattern '{allowed}'"

    return False, f"host '{host}' is not in allowed_domains"


def should_scrub_env(secrets: SecretsPolicy, var_name: str) -> tuple[bool, str]:
    """Return (True, reason) if an environment variable should be scrubbed."""
    for allowed_pat in secrets.allow_env_vars:
        if fnmatch.fnmatchcase(var_name, allowed_pat):
            return False, ""

    upper_name = var_name.upper()
    for scrub_pat in secrets.scrub_env_patterns:
        if fnmatch.fnmatchcase(upper_name, scrub_pat.upper()):
            return True, f"matched scrub pattern '{scrub_pat}'"

    return False, ""
