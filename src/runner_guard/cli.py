"""Command-line interface for runner-guard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from runner_guard import __version__
from runner_guard.policy import PolicyError, default_policy, load_policy, save_policy
from runner_guard.report import render_json_report, render_markdown_report, write_report_file
from runner_guard.sandbox import run_sandboxed_command


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="runner-guard",
        description="CI/CD build-step egress and supply-chain sandbox monitor.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # init-policy
    init_parser = subparsers.add_parser(
        "init-policy",
        help="Generate a declarative egress and secret-access policy JSON file.",
    )
    init_parser.add_argument(
        "--out",
        default="policy.json",
        help="Output path for the generated policy file (default: policy.json).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output file if it already exists.",
    )

    # run
    run_parser = subparsers.add_parser(
        "run",
        help="Run a build/install command inside the runner-guard sandbox.",
    )
    run_parser.add_argument(
        "--policy",
        required=True,
        help="Path to the declarative policy JSON file.",
    )
    mode_group = run_parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--audit-only",
        action="store_true",
        help="Log violations without blocking egress or failing the build.",
    )
    mode_group.add_argument(
        "--enforce",
        action="store_true",
        help="Block disallowed egress and return non-zero on policy violations.",
    )
    run_parser.add_argument(
        "--md",
        dest="md_out",
        default=None,
        help="Write Markdown supply-chain audit report to this path.",
    )
    run_parser.add_argument(
        "--json",
        dest="json_out",
        default=None,
        help="Write JSON supply-chain audit report to this path.",
    )
    run_parser.add_argument(
        "--cwd",
        default=None,
        help="Working directory for the sandboxed command (default: current directory).",
    )
    run_parser.add_argument(
        "--no-proxy",
        action="store_true",
        help="Disable the local HTTP/HTTPS egress-monitoring proxy.",
    )
    run_parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to execute inside the sandbox (prefix with --).",
    )

    return parser


def _cmd_init_policy(args: argparse.Namespace) -> int:
    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        print(
            f"Error: {out_path} already exists. Use --force to overwrite.",
            file=sys.stderr,
        )
        return 2
    policy = default_policy()
    saved = save_policy(policy, out_path)
    print(f"Wrote default policy to {saved}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: no command specified. Usage: runner-guard run --policy policy.json -- <command...>", file=sys.stderr)
        return 2

    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(f"Error loading policy: {exc}", file=sys.stderr)
        return 2

    if args.audit_only:
        mode = "audit-only"
    elif args.enforce:
        mode = "enforce"
    else:
        mode = policy.mode

    report = run_sandboxed_command(
        command=cmd,
        policy=policy,
        policy_path=str(args.policy),
        mode=mode,
        cwd=args.cwd,
        use_proxy=not args.no_proxy,
    )

    md_content = render_markdown_report(report)
    if args.md_out:
        write_report_file(md_content, args.md_out)
    if args.json_out:
        write_report_file(render_json_report(report), args.json_out)

    if not args.md_out and not args.json_out:
        print(md_content)
    else:
        print(
            f"[runner-guard] mode={report.mode} exit={report.final_exit_code} "
            f"violations={report.summary.get('total_violations', 0)} "
            f"egress={report.summary.get('egress_total', 0)}",
            file=sys.stderr,
        )

    return report.final_exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for runner-guard."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "init-policy":
        return _cmd_init_policy(args)
    if args.subcommand == "run":
        return _cmd_run(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
