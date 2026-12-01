# runner-guard

[![CI](https://github.com/Kaathihan/runner-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/runner-guard/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/runner-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/runner-guard/actions/workflows/codeql.yml)

**CI/CD Build-Step Egress & Supply-Chain Sandbox Monitor**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="runner-guard sandbox preview" src="assets/hero-dark.svg" width="880">
</picture>

`runner-guard` wraps untrusted or third-party CI/CD build, test, and package-install commands in a zero-dependency Python sandbox that:

- **Scrubs sensitive environment variables** (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `*_TOKEN`, `*_SECRET*`, etc.) unless explicitly allowlisted.
- **Intercepts outbound HTTP & HTTPS (`CONNECT`) traffic in real time** via an ephemeral local proxy (`127.0.0.1:<port>`) injected through `HTTP_PROXY` / `HTTPS_PROXY`, logging every request and blocking disallowed domains/ports in `--enforce` mode.
- **Monitors sensitive filesystem paths & workspace drops** (`~/.ssh`, `~/.aws`, `*.pem`, rogue executables/hidden scripts) via pre/post execution snapshots.
- **Enforces execution limits** (`max_duration_seconds`, `max_child_processes`).
- **Generates Markdown & JSON supply-chain audit reports** suitable for CI job summaries and compliance artifacts.

## Architecture

```mermaid
flowchart LR
    CLI["runner-guard CLI"] --> Policy["policy.json Loader & Validator"]
    Policy --> Sandbox["Sandbox Runner (subprocess)"]
    Sandbox --> EnvScrub["Env Var Scrubber"]
    Sandbox --> SnapPre["Pre-Run FS & Secret Snapshot"]
    Sandbox --> Proxy["Local HTTP/CONNECT Proxy (127.0.0.1:ephemeral)"]
    Build["Build / Install Command"] -->|"HTTP_PROXY / HTTPS_PROXY"| Proxy
    Proxy -->|"Allowed Domain & Port"| Upstream["Upstream Registry / Host"]
    Proxy -->|"Disallowed (enforce)"| Block["403 Forbidden + Violation"]
    Build --> SnapPost["Post-Run FS & Secret Snapshot"]
    SnapPre --> Report["Audit Report (Markdown + JSON)"]
    SnapPost --> Report
    Proxy --> Report
    EnvScrub --> Report
```

## Installation

Requires **Python 3.11+** with **zero runtime dependencies**.

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Quick Start

1. **Generate a declarative policy:**

```bash
runner-guard init-policy --out policy.json
```

2. **Run a build command in enforce mode:**

```bash
runner-guard run \
  --policy policy.json \
  --enforce \
  --md report.md \
  --json report.json \
  -- pip install -r requirements.txt
```

3. **Run in audit-only mode (log violations without failing the build):**

```bash
runner-guard run \
  --policy policy.json \
  --audit-only \
  --md report.md \
  -- pytest
```

## Policy Schema (`policy.json`)

```json
{
  "version": "1.0",
  "mode": "enforce",
  "egress": {
    "enabled": true,
    "allowed_domains": [
      "pypi.org",
      "*.pypi.org",
      "files.pythonhosted.org",
      "registry.npmjs.org",
      "github.com",
      "*.github.com"
    ],
    "allowed_ports": [80, 443],
    "blocked_domains": []
  },
  "secrets": {
    "scrub_env_patterns": [
      "*SECRET*",
      "*TOKEN*",
      "*KEY*",
      "*PASSWORD*",
      "*CREDENTIAL*",
      "AWS_*",
      "NPM_TOKEN",
      "PYPI_TOKEN",
      "DOCKER_*"
    ],
    "allow_env_vars": [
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
      "VIRTUAL_ENV"
    ],
    "blocked_paths": [
      "~/.ssh",
      "~/.aws",
      "~/.gnupg",
      "~/.kube",
      "~/.npmrc",
      "~/.pypirc",
      "*.pem",
      "*.key",
      "*.p12"
    ]
  },
  "limits": {
    "max_duration_seconds": 300.0,
    "max_child_processes": 64
  }
}
```

## Field Use Cases

### 1. Blocking Malicious `postinstall` / `setup.py` Exfiltration in CI
- **Scenario**: Installing third-party npm or PyPI packages in a CI runner that holds `AWS_SECRET_ACCESS_KEY` or `GITHUB_TOKEN` in the environment.
- **Command**: `runner-guard run --policy policy.json --enforce --md report.md -- pip install -r requirements.txt`
- **Outcome**: Scrubs secret env vars before execution, routes outbound traffic through the ephemeral local proxy, and blocks any `CONNECT` to unapproved domains with `403 Forbidden`.

### 2. Detecting Rogue Filesystem Drops & Credential Harvesting in Build Scripts
- **Scenario**: A third-party Makefile or test suite runs on a developer workstation or self-hosted runner with `~/.ssh`, `~/.aws`, or `*.pem` files present.
- **Command**: `runner-guard run --policy policy.json --enforce --json audit.json -- make test`
- **Outcome**: Captures pre/post filesystem snapshots to flag any newly dropped executables or hidden scripts and verifies sensitive credential paths remained untouched.

### 3. Dry-Run Egress Discovery for Legacy CI Pipelines
- **Scenario**: DevSecOps wants to build a strict domain allowlist for a complex build pipeline without breaking existing developer workflows on day one.
- **Command**: `runner-guard run --policy policy.json --audit-only --md egress-audit.md -- pytest`
- **Outcome**: Logs every outbound domain, port, and child-process count to `egress-audit.md` without failing the job, providing an exact allowlist baseline before switching to `--enforce`.

## Runnable Examples

Self-contained demo scripts and sample outputs are available in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) — macOS/Linux bash script that initializes a default policy and runs a sandboxed Python command in a temporary directory.
- [`examples/demo.ps1`](examples/demo.ps1) — Windows PowerShell equivalent.
- [`examples/sample-audit-report.md`](examples/sample-audit-report.md) — Sample supply-chain audit report generated by `runner-guard run`.

```bash
./examples/demo.sh
```

## Development & Testing

```bash
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
