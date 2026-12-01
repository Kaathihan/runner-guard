# runner-guard Supply-Chain Audit Report (PASS)

## Execution Summary

| Field | Value |
| --- | --- |
| Command | `python3 -c 'print('"'"'clean build'"'"')'` |
| Mode | `enforce` |
| Policy | `policy.json` |
| Duration | `0.500s` |
| Command Exit Code | `0` |
| Final Exit Code | `0` |
| Egress Proxy | `http://127.0.0.1:58621` |
| Max Observed Child Processes | `0` |
| Total Violations | `0` (enforced: `0`) |
| Egress Requests | `0` (allowed: `0`, blocked: `0`, audit-flagged: `0`) |
| Scrubbed Env Vars | `2` |
| Filesystem Events | `0` |

## Policy Violations

No policy violations detected.

## Egress Network Activity

No outbound HTTP/HTTPS requests intercepted.

## Scrubbed Environment Variables

| Variable | Reason |
| --- | --- |
| `ANTIGRAVITY_CREDENTIAL_SCOPE` | matched scrub pattern '*CREDENTIAL*' |
| `ANTIGRAVITY_CSRF_TOKEN` | matched scrub pattern '*TOKEN*' |

## Filesystem & Sensitive-Path Events

No workspace or sensitive-path changes detected.
