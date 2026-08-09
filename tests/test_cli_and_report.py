"""CLI and report generation tests for runner-guard."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from runner_guard.cli import main


def test_cli_init_policy_and_force(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    rc = main(["init-policy", "--out", str(policy_file)])
    assert rc == 0
    assert policy_file.is_file()

    # Second run without --force fails
    rc_dup = main(["init-policy", "--out", str(policy_file)])
    assert rc_dup == 2

    # With --force succeeds
    rc_force = main(["init-policy", "--out", str(policy_file), "--force"])
    assert rc_force == 0


def test_cli_run_writes_markdown_and_json_reports(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    md_file = tmp_path / "report.md"
    json_file = tmp_path / "report.json"

    assert main(["init-policy", "--out", str(policy_file)]) == 0

    rc = main(
        [
            "run",
            "--policy",
            str(policy_file),
            "--enforce",
            "--cwd",
            str(tmp_path),
            "--md",
            str(md_file),
            "--json",
            str(json_file),
            "--",
            sys.executable,
            "-c",
            "print('hello sandbox')",
        ]
    )

    assert rc == 0
    assert md_file.is_file()
    assert json_file.is_file()

    md_text = md_file.read_text(encoding="utf-8")
    assert "# runner-guard Supply-Chain Audit Report (PASS)" in md_text

    json_data = json.loads(json_file.read_text(encoding="utf-8"))
    assert json_data["mode"] == "enforce"
    assert json_data["final_exit_code"] == 0
