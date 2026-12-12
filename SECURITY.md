# Security Policy

## Supported Versions

| Version line | Status |
| --- | --- |
| 0.1.x (Latest: `0.1.4`) | Supported |
| 0.0.x | Legacy (upgrade to `0.1.4` recommended) |
| pre-0.0.1 snapshots | Unsupported |

## Reporting a Vulnerability

Report security issues privately to:

- Email: `hello@dazestack.com`
- Fallback: `mail@ashishdungdung.com`

Please do not open public issues for vulnerabilities before a fix is available.

## What to Include

- Affected command/function/path
- Reproduction steps
- Impact assessment
- Suggested mitigation (if available)
- Whether the issue is configuration-specific or default-path

## Response Targets

- Initial acknowledgement: within 72 hours
- Triage/update: within 7 days
- Fix timeline: based on severity and reproducibility

## Security Baseline in This Project

The installer includes:

- Input validation for user-facing values (domain/email/user)
- Per-site Linux user isolation (`wp_<pool>` with `nologin` shell, `0750` dirs, `0640` files, `0600` `wp-config.php`)
- Encrypted credentials (`AES-256-CBC` + `PBKDF2`)
- Encrypted scheduled database and optional upload backups
- Atomic registry locking for state updates
- Nginx catch-all unknown-Host drop (`00-default-catchall.conf`), PHP-scoped rate limiting (`50r/s`), and Wordfence `/wp-content/wflogs/` denial
- Redis Unix socket (`port 0`), `FLUSHALL` disabled, and group-scoped socket access
- UFW + multi-site `fail2ban` (`backend = auto` monitoring both global and per-site Nginx error logs)
- Cloudflare real-IP integration support

## Scope Notes

- The script performs privileged system operations and must be run with trusted inputs.
- Operational security still depends on host hardening, patching cadence, and access controls.
- Review `dazestack-wp-audit.md` for latest audit status and open risks.
