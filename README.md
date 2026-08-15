# runner-guard

**CI/CD Build-Step Egress & Supply-Chain Sandbox Monitor**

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

## Development & Testing

```bash
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
