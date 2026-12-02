# runner-guard

[![CI](https://github.com/Kaathihan/runner-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/runner-guard/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/runner-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/runner-guard/actions/workflows/codeql.yml)

CI/CD build-step egress proxy, env scrubber, and filesystem monitor. Python 3.11+, zero runtime dependencies.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="runner-guard sandbox preview" src="assets/hero-dark.svg" width="880">
</picture>

`runner-guard` wraps untrusted build, test, or install commands in a subprocess sandbox. It scrubs secret env vars (`*SECRET*`, `*TOKEN*`, `*KEY*`, `AWS_*`, etc.) unless allowlisted, routes outbound HTTP and HTTPS `CONNECT` traffic through an ephemeral local proxy (`127.0.0.1:<port>` via `HTTP_PROXY`/`HTTPS_PROXY`), snapshots pre/post filesystem state around sensitive paths (`~/.ssh`, `~/.aws`, `*.pem`) and dropped executables, enforces `max_duration_seconds` and `max_child_processes`, and writes Markdown and JSON reports.

## How it works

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

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Usage

Generate a default `policy.json` (covers `egress`, `secrets`, and `limits`):

```bash
.venv/bin/runner-guard init-policy --out policy.json
```

Run a build command in `--enforce` mode (blocks disallowed domains with `403`) or `--audit-only` mode (logs violations without failing the build):

```bash
.venv/bin/runner-guard run \
  --policy policy.json \
  --enforce \
  --md report.md \
  --json report.json \
  -- pip install -r requirements.txt

.venv/bin/runner-guard run \
  --policy policy.json \
  --audit-only \
  --md report.md \
  -- pytest
```

## Examples

Run [`examples/demo.sh`](examples/demo.sh) (or [`examples/demo.ps1`](examples/demo.ps1) on Windows). See [`examples/sample-audit-report.md`](examples/sample-audit-report.md) for sample output.

## Tests

```bash
.venv/bin/pytest -q
```

14 tests covering env scrubbing, HTTP/CONNECT egress enforcement, filesystem snapshots, process limits, and reporting.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
