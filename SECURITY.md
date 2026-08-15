# Security Policy — runner-guard

## What needs protecting

`runner-guard` wraps untrusted CI/CD build, test, and install commands to scrub sensitive environment variables, intercept/block outbound HTTP/HTTPS (`CONNECT`) egress via an ephemeral `127.0.0.1` proxy, monitor sensitive filesystem paths, and enforce duration/process limits.

- **Assets at risk:** CI secrets (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `*_TOKEN`, `*_SECRET*`), SSH/TLS keys (`~/.ssh`, `~/.aws`, `*.pem`), workspace integrity, and outbound network policy enforcement.
- **Threat actors & vectors:** Malicious install/build scripts (e.g., `postinstall`, `setup.py`) attempting credential exfiltration via env vars or direct sockets bypassing `HTTP_PROXY`, dropping backdoors in the workspace, or spawning fork bombs.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| Environment variable scrubbing (`sandbox.py`, `policy.py`) | Strips sensitive `*_TOKEN`, `*_SECRET*`, cloud, and CI credentials before spawning child processes unless explicitly allowlisted. | OWASP A02, A05, SLSA |
| Localhost HTTP/CONNECT egress proxy (`monitor.py`) | Binds an ephemeral `127.0.0.1` proxy and enforces domain/port allowlists in `--enforce` mode. | OWASP A10 (SSRF / Egress Control), CIS |
| Pre/post filesystem diffing & resource limits | Detects modifications to sensitive paths and newly dropped executables; enforces `max_duration_seconds` and `max_child_processes`. | OWASP A08, A09 |
| Zero external runtime dependencies | Python 3.11+ standard library only. | OWASP A06, SLSA |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

`runner-guard` scrubs sensitive environment variables by default. Only pass tokens via `--allow-env` when strictly required by a trusted build step, and never log allowlisted secret values in audit reports.

## Known limits

- Proxy enforcement relies on `HTTP_PROXY`/`HTTPS_PROXY` cooperation; a malicious binary making raw TCP/UDP syscalls without kernel-level network namespaces/iptables can bypass the userspace proxy.
- Filesystem monitoring uses pre/post snapshots rather than real-time kernel `fanotify`/`eBPF` hooks.
- Does not provide full OS containerization; pair with ephemeral CI runners for untrusted code.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/runner-guard/security/advisories/new
