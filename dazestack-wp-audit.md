# DazeStack WP - Current Audit Report

Audit date: December 12, 2026
Script line: `v0.1.4 (Core)` + Phase 14 UFW/Fail2ban & multi-site hardening
Scope: `dazestack-wp.sh` behavior, functionality, and operational docs currently in this repository

## Executive Summary

DazeStack WP has moved significantly beyond the initial baseline, incorporating critical architectural fixes and runtime enhancements validated during live production migration onto Ubuntu 26.04.1 LTS ("Resolute Raccoon") on AMD EPYC hardware.

Current posture:

- Security controls are materially hardened, with automated privilege containment, parameter shielding under `set -u`, and atomic locking.
- The platform is certified and battle-tested for production environments on Ubuntu 24.04 LTS and Ubuntu 26.04 LTS.
- The 0-byte stream truncation FastCGI compression bug behind CDNs (Cloudflare) is completely resolved.
- Full-page caching is hardened against silent header/cookie bypasses, persistent against `tmpfiles.d` evictions, and optimized with 4MB FastCGI RAM buffers.
- Bulk WP-CLI ingestion and catalog update operations are protected against archive purge floods.

Recommended status: **Production-ready** for high-traffic WordPress & WooCommerce deployments on Ubuntu 24.04 / 26.04 LTS.

## What Changed Recently (v0.1.4 Phase 14 UFW/Fail2ban Lockout Fix & v0.1.3 Multi-Site Hardening)

- **Phase 14 UFW & Fail2ban Lockout Prevention (`v0.1.4`)**: Extracted `detect_ssh_port()` to eliminate `sshd -T | awk ... exit` `SIGPIPE` (`22\n22`) multiline failures, enforced explicit numeric `80/tcp`, `443/tcp`, and SSH port verification in `configure_firewall_preserve()` pre- and post-`ufw --force enable` (automatically disabling UFW on missing allow rules), and tuned Fail2ban `ignoreip = 127.0.0.1/8 ::1` + `nginx-limit-req` `maxretry = 15`/`findtime = 60`.

- **True Per-Site OS User Isolation & `realpath_cache` Restoration**: Added `resolve_site_user()`, `ensure_site_system_user()`, `remove_site_system_user()`, and `apply_site_filesystem_permissions()` so each site runs under `wp_<pool>` (`0750` dirs, `0640` files, `0600` `wp-config.php`), grants `www-data` static read access and `wp_<pool>` Redis socket access, runs `run_wp_cli()` as the site owner, and omits `open_basedir` by default (`ENABLE_OPEN_BASEDIR=false`) to keep `realpath_cache_size = 16M` fast.
- **Adaptive Multi-Site Sizing & Heavy Plugin Compatibility**: `PHP_PM_MODE=auto` switches to `pm = ondemand` (2x burst ceiling) at `3+` sites, `rebalance_php_pools()` fixes subshell piping (`< <(jq ...)`), `PHP_MAX_INPUT_VARS` defaults to `5000`, MariaDB reserves `30%` RAM for InnoDB (>2 GB hosts) with `utf8mb4_unicode_520_ci` and `tmp_table_size`/`table_open_cache` tuning, OPcache scales dynamically (`128`/`256`/`512` MB), and Redis uses `allkeys-lfu` + `WP_REDIS_SELECTIVE_FLUSH=true` with `FLUSHALL` disabled.
- **Nginx Multi-Vhost, Cache & Rate-Limit Hardening**: Added scheme-gated HSTS/Alt-Svc maps (`$dazestack_hsts_header`, `$dazestack_alt_svc_*`), `00-default-catchall.conf` unknown-Host rejection (`444` / `ssl_reject_handshake on`), PHP-scoped `50r/s` (`burst=60`) rate limits, `/wp-login.php` `burst=5`, Wordfence `/wp-content/wflogs/` deny shield, `30s` `404` cache TTL, and marketing query normalization (`$dazestack_cache_uri`).
- **Operations, Fail2ban & Cron Resilience**: Configured `backend = auto` on Fail2ban Nginx jails over `/var/log/nginx/error.log` and `/var/www/*/logs/error.log`, parallel `wp cron event run --due-now` (`xargs -0 -P 4`), checksum-guarded MariaDB restarts in `apply_auto_tuning()`, live-file-tolerant upload backups (`--warning=no-file-changed`), and `ENABLE_NGINX_AUTO_UPDATE=false` default.

## Earlier Release Baseline (v0.1.2 Hardening & Cross-Project Optimizations)

- **PHP 8.6, MariaDB 12.3 LTS, Redis 8.x, OpenSSL 3.6.5 & Nginx 1.30.8 Defaults + In-Place `upgrade-php` Migration**: Upgraded default `PHP_TARGET_VERSION` to `8.6` via `packages.sury.org/php/` (DEB822, supporting both Ubuntu 24.04 `noble` and Ubuntu 26.04 `resolute`), preserved native `8.5` fallback, configured `update-alternatives`, added `upgrade-php [version]`, updated MariaDB default to `12.3` LTS (`ENABLE_MARIADB_OFFICIAL_REPO=true`), standardized Redis `8.x` to DEB822 (`redis.sources` with `Release` probe + `supervised auto`), capped `resolve_latest_openssl_ref()` to OpenSSL `3.5.x/3.6.x` (`openssl-3.6.5` fallback), and updated Nginx (`1.30.8`) and Zstd (`v1.6.0`) fallbacks.
- **Parallel AVIF & WebP Optimization & Multi-Vhost Standardization**: Upgraded default AVIF/WebP image optimization (`ENABLE_IMAGE_OPTIMIZATION=true`) to multi-core parallel conversion (`xargs -P`, concurrent per-file WebP+AVIF, `avifenc -j 1`, `flock` lock, atomic `.tmp` size-checked swaps, `wordpress-http3-headers.conf` in `wordpress-images.conf`, automatic refresh on `upgrade-sites`/`auto-tune`); symlinked `/usr/local/sbin/dazestack-wp -> /usr/sbin/dazestack-wp` on `.deb` installs + dynamic cron CLI resolution, standardized `update_vhost_image_optimization()`, `cache_status_for_site()`, and `delete_site()` on `find_vhost_files_for_domain()`, and added `curl` timeouts across downloaders.

- **Nginx Security, `Vary`, and HTTP/3 `Alt-Svc` Inheritance Fix**: Split security headers + `Vary: Accept-Encoding` into `/etc/nginx/snippets/wordpress-security-headers.conf` and HTTP/3 `Alt-Svc` into `/etc/nginx/snippets/wordpress-http3-headers.conf`, injecting them across multi-line and single-line `location` blocks (and all matching domain vhosts via `find_vhost_files_for_domain()`) so child `add_header` directives never strip parent HSTS, security headers, or HTTP/3 advertisements.
- **FastCGI Cache `Set-Cookie`, `HEAD`, & Binary Purge Safety**: Added `$skip_cache_set_cookie` map on `$upstream_http_set_cookie` for WordPress auth/session/WooCommerce/PHPSESSID cookies, restricted `fastcgi_cache_methods` to `GET` only, and switched `purge_fastcgi_microcache_for_domain()` to `grep -arlZ` with optional port matching.
- **Empty-Body (`< 64` Bytes) Cache Probe Detection**: Upgraded `cache-status` and `cache-deep-check` from `HEAD` to `GET` with HTTP status + byte-size verification (`EMPTY_BODY` / `WARN_EMPTY_BODY`).
- **Multi-Tier Cache Purge (`flush-cache [domain|--all]`)**: Unified Redis object cache flush, transients, PHP-FPM/OPcache reload, surgical per-domain (or global) FastCGI microcache removal, and Nginx reload; wired per-domain FastCGI purge into `wp-bulk-finish`.
- **Expanded Nginx Vhost Probe Shield & Safe File Permissions**: Blocked `wp-content/debug.log`, `wp-config.php.*` backups, `wlwmanifest.xml`, webshell/DB-admin probes, and PHP execution in `wp-content/cache/` & `backups*`; separated `create_site()` permissions to `0755` directories / `0644` files.
- **Bash `set -Eeuo pipefail`, SIGPIPE, & Config State Fixes**: Fixed `((++ssl_candidates))` in `enable_http3_for_all_ssl_vhosts()`, resolved Nginx QUIC duplicate `reuseport` collisions across multi-site SSL vhosts, eliminated 17 `| grep -q` SIGPIPE hazards under `pipefail`, fixed portable POSIX/BSD/GNU `awk` server matching + single-line/comment handling, preserved on-disk dynamic Brotli/Zstd toggles & levels across `auto-tune`, resolved `NGINX_SOURCE_VERSION` prior to saving `nginx-build.json`, gated `phase_health_check()` module checks on `NGINX_BUILD_*_REQUIRED`, switched Cloudflare IP temp files to `mktemp`, protected `safe_cleanup()` against base directory removal, and added interactive menu options `25–28`.
- **Redis Unix Socket & `/proc` Credential Hardening**: Enforced zero-TCP Unix domain socket (`/run/redis/redis-server.sock`, `port 0`), `REDISCLI_AUTH` via `redis_exec()`, STDIN query piping (`mysql <<< "$query"`), bounded `WP_MEMORY_LIMIT` (`<= 512M`), `cd "$wp_root"` for `wp-cron.php`, Debian `/usr/sbin/dazestack-wp` packaging compliance, and CI unit tests (`tests/test_safety_and_validation.sh`, `tests/test_php_package.sh`).

## What Changed Previously (v0.1.1 Hardening & Production Verification)

- **Ubuntu 26 Native-First Architecture**: Bypasses `ppa:ondrej/php` and third-party Redis repositories on Ubuntu 26+ (`VERSION_ID >= 26`) to consume canonical native PHP 8.5 and Redis 8.x packages, eliminating APT exit 100 crashes.
- **PHP 8.5 OPcache Virtualization**: Resolved false-positive checks for `php8.5-opcache` by checking runtime core availability via `php -m`.
- **OpenSSL 3.5.1 LTS QUIC Pin**: Pinned official OpenSSL dependency to `openssl-3.5.1`, avoiding unreleased OpenSSL 4.x breaking API changes under GCC 15 `-Werror`.
- **Dynamic Module Cache Purge**: Defaulted repository to maintained `nginx-modules/ngx_cache_purge` supporting dynamic `.so` compilation.
- **FastCGI CDN Stream Truncation Resolution**: Disabled origin dynamic `brotli` and `zstd` by default, serving reliable native `gzip on;` for FastCGI dynamic responses while retaining kernel `sendfile` static pre-compressed assets (`brotli_static on;`, `zstd_static on;`).
- **FastCGI Cache Header & Cookie Hardening**: Added `fastcgi_ignore_headers Cache-Control Expires Set-Cookie;` and removed `$upstream_http_set_cookie` from `fastcgi_no_cache` to ensure standard WordPress headers and session/tracking cookies do not force uncached responses.
- **Persistent systemd-tmpfiles Cache Definition**: Installed `/etc/tmpfiles.d/nginx-cache.conf` (`0755` for `/var/cache/nginx`, `0700` for `/var/cache/nginx/microcache`), preventing 5-second cache-lock timeout freezes from missing cache directories.
- **Enlarged FastCGI Buffers in RAM**: Upgraded `fastcgi_buffers 64 64k` (4MB total RAM), `fastcgi_buffer_size 128k`, `fastcgi_busy_buffers_size 256k`, and `fastcgi_temp_file_write_size 256k` to handle heavy WooCommerce / faceted catalog payloads in RAM without disk buffering bottlenecks.
- **Extended Default Cache TTL**: Extended `FASTCGI_CACHE_TTL` default from `60s` to `10m` for optimal origin offloading, relying on event-driven instant purges.
- **Bulk Operation Purge Flood Prevention**: Added `wp-bulk-start`, `wp-bulk-finish`, and `wp-bulk-run` commands and defaulted `purge_archive_on_edit = 0` in Nginx Helper to prevent catastrophic archive purge floods during large WP-CLI imports.
- **Automated Unit Test Suite**: 38 test cases covering pure validation functions, parameter expansion under `set -u`, and OS release detection (100% passing).

## Incident-Focused Verification (Cache Purge Readiness)

Observed troubleshooting pattern:

- Build state recorded `source/success`, but cache purge module/runtime checks were false.
- Source rebuild with strict flags was required to force module build validation.

Current expected success indicators:

- module file exists: `ngx_http_cache_purge_module.so`
- loader conf exists in `/etc/nginx/modules-enabled`
- deep check reports cache purge module available
- source build exits successfully

Operational command:

```bash
sudo bash dazestack-wp.sh cache-purge-check
```

## Legacy Findings Mapping (Pre-0.0.1 -> Current)

| Legacy area | Historical status | Current status |
| --- | --- | --- |
| Domain/input validation | Critical concern | Addressed with validation/sanitization functions |
| SQL/command injection exposure | Critical concern | Reduced by strict validation + controlled variable handling |
| Credential storage | Plaintext concern | Encrypted credential workflow in place |
| Registry locking | Race-condition concern | Atomic lock strategy implemented |
| Backup encryption | Missing/weak | Encrypted DB flow present; optional encrypted file archives supported (`BACKUP_INCLUDE_FILES`) |
| MySQL socket handling | Brittle detection concern | Multi-method socket detection implemented |
| Nginx security baseline | Incomplete | Security headers/rate-limit baseline included |
| Health checks | Limited | Extended multi-service diagnostics present |
| Logging sensitivity | Redaction concern | Sanitization helpers implemented; wait-time metrics accurate |
| Cache purge module confidence | Not explicit | Dedicated readiness check + standard `fastcgi_cache_purge` syntax wired |
| Multi-tenant Redis scalability | Limited to 15 sites | Dynamically scales with `REDIS_MAX_DBS` (default 64) + DB 0 fallback |
| Headless CLI automation | Interactivity blocks | Non-interactive `--force` flag supported for `delete-site` |
| WordPress Cron privilege | Root execution hazard | Parallel `wp cron event run --due-now` (`xargs -P 4`) run strictly under each site's owning user (`wp_<pool>` / `www-data`) |
| SSL canonical redirect | Loop risk (`ERR_TOO_MANY_REDIRECTS`) | Automated WP `siteurl`/`home` HTTPS synchronization via WP-CLI |
| Fail2ban on Ubuntu 24.04/26.04 | Missing auth.log / silent per-site logs | `backend = systemd` for `[sshd]` + `backend = auto` across `/var/log/nginx/error.log` & `/var/www/*/logs/error.log` |
| FastCGI microcache reload | Browser reload bypasses cache | `max-age=0` bypass removed; cache served reliably |
| Cloudflare Real-IP updates | Blanking risk on curl timeout | IP presence verification guard before config commit |
| Stale Certbot renewals | Orphaned renewal errors on deleted sites | `certbot delete` integrated into `delete-site` |
| Site access/error logs | Unbounded growth | Added to `/etc/logrotate.d/dazestack-wp` |

## Current Strengths

- Stronger input validation for domain/email/admin user paths
- Encrypted secrets/backups and explicit credentials directory controls
- Recovery-oriented Nginx module handling and config validation hooks
- Built-in diagnostics for caching, compression, health, and purge readiness
- Source-build aware Nginx state tracking
- Non-interactive automation support for CI/CD environments

## Open Risks and Gaps

These are not blockers for all environments, but should be managed:

1. Automated unit checks (`tests/test_safety_and_validation.sh`, `tests/test_php_package.sh`) and GitHub Actions CI cover pure functions, syntax, and Debian packaging, while full-stack Ubuntu install paths remain validated via staging deploys.
2. Script requires root and performs broad system changes.
3. Dependency and repository availability can affect deterministic builds.
4. Security posture depends on host lifecycle controls (patching, SSH policy, monitoring, incident response).

## Recommended Production Controls

1. Run initial deployment in staging first.
2. Capture and retain `/var/log/dazestack-wp/` during rollout.
3. Validate `health-check`, `cache-deep-check`, and `cache-purge-check` after each major update.
4. Maintain off-host backup copies in addition to local encrypted backups.
5. Enforce infrastructure access controls and patch cadence.

## Version Tracking Notes

Use `CHANGELOG.md` as the canonical version timeline.

- `pre-0.0.1`: legacy audit snapshot context only
- `0.0.1`: first stable documented release line
- `0.1.0 (2026-09-04)`: Ubuntu 26.04/24.04 LTS certified, multi-gigabit kernel stack, OpenSSL 3.4+, Post-Quantum TLS 1.3, Systemd overrides, MariaDB 11.4 LTS, Redis LTS with Unix socket
- `0.1.1 (2026-09-06)`: Live production hardening, FastCGI CDN compression fix, `fastcgi_ignore_headers`, persistent `tmpfiles.d` microcache, 4MB RAM FastCGI buffers, 10m TTL, and WP-CLI bulk purge protection
- `0.1.2 (2026-12-07)`: Security header inheritance fix, `$skip_cache_set_cookie` + `GET`-only FastCGI caching, `< 64`-byte empty-body probe guard, `flush-cache` multi-tier purge, expanded probe shield, and `set -Eeuo pipefail` hardening
- `0.1.3 (2026-12-12)`: Per-site OS user isolation (`wp_<pool>`), adaptive `pm = ondemand` (3+ sites), `realpath_cache` restoration, `PHP_MAX_INPUT_VARS=5000`, 30% MariaDB RAM scaling & `utf8mb4_unicode_520_ci`, scheme-gated HSTS/Alt-Svc maps, `00-default-catchall.conf`, PHP-scoped rate limits, marketing query normalization, `30s` 404 TTL, Wordfence `/wp-content/wflogs/` deny shield, Redis `allkeys-lfu` + selective flush, parallel `wp cron event run --due-now`, Fail2ban `backend = auto`, `AGENTS.md`, and Graphify AST navigation setup
- `0.1.4 (2026-12-12)`: Phase 14 UFW/Fail2ban lockout fix (`detect_ssh_port()`, explicit `80/tcp`/`443/tcp`/SSH pre- and post-enable UFW verification with auto-rollback, `ufw --force enable`, Fail2ban `ignoreip` + `nginx-limit-req` `maxretry = 15`/`findtime = 60`)

## Final Assessment

Compared to the legacy pre-release audit, the current codebase demonstrates clear security and operability progress.

Risk level: **Moderate (managed)** for supported Ubuntu environments with disciplined operations.

This report is a technical project audit summary, not a third-party certification.
