"""Unit tests for runner_guard.policy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runner_guard.models import EgressPolicy, SecretsPolicy
from runner_guard.policy import (
    PolicyError,
    default_policy,
    is_egress_allowed,
    load_policy,
    match_domain,
    save_policy,
    should_scrub_env,
)


def test_default_policy_roundtrip(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    original = default_policy()
    save_policy(original, policy_path)

    loaded = load_policy(policy_path)
    assert loaded == original


def test_load_policy_errors(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(PolicyError, match="Invalid JSON"):
        load_policy(bad_json)

    bad_mode = tmp_path / "bad_mode.json"
    bad_mode.write_text(json.dumps({"mode": "invalid"}), encoding="utf-8")
    with pytest.raises(PolicyError, match="Invalid policy mode"):
        load_policy(bad_mode)

    bad_limits = tmp_path / "bad_limits.json"
    bad_limits.write_text(json.dumps({"limits": {"max_duration_seconds": -5}}), encoding="utf-8")
    with pytest.raises(PolicyError, match="max_duration_seconds"):
        load_policy(bad_limits)


def test_match_domain() -> None:
    assert match_domain("pypi.org", "pypi.org") is True
    assert match_domain("PyPI.ORG.", "pypi.org") is True
    assert match_domain("files.pypi.org", "*.pypi.org") is True
    assert match_domain("a.b.pypi.org", "*.pypi.org") is True
    assert match_domain("pypi.org", "*.pypi.org") is False
    assert match_domain("evilpypi.org", "*.pypi.org") is False


def test_is_egress_allowed() -> None:
    egress = EgressPolicy(
        enabled=True,
        allowed_domains=["pypi.org", "*.github.com"],
        allowed_ports=[80, 443],
        blocked_domains=["gist.github.com"],
    )

    ok, _ = is_egress_allowed(egress, "pypi.org", 443)
    assert ok is True

    ok, _ = is_egress_allowed(egress, "api.github.com", 443)
    assert ok is True

    ok, reason = is_egress_allowed(egress, "gist.github.com", 443)
    assert ok is False
    assert "blocked_domains" in reason

    ok, reason = is_egress_allowed(egress, "pypi.org", 22)
    assert ok is False
    assert "allowed_ports" in reason

    ok, reason = is_egress_allowed(egress, "evil.example.com", 443)
    assert ok is False
    assert "not in allowed_domains" in reason


def test_should_scrub_env() -> None:
    secrets = SecretsPolicy(
        scrub_env_patterns=["*SECRET*", "*TOKEN*", "AWS_*"],
        allow_env_vars=["PUBLIC_TOKEN", "PATH"],
    )

    assert should_scrub_env(secrets, "AWS_SECRET_ACCESS_KEY")[0] is True
    assert should_scrub_env(secrets, "GITHUB_TOKEN")[0] is True
    assert should_scrub_env(secrets, "PUBLIC_TOKEN")[0] is False
    assert should_scrub_env(secrets, "PATH")[0] is False
    assert should_scrub_env(secrets, "HOME")[0] is False
