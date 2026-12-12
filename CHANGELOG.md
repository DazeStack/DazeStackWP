# Changelog

All notable changes to DazeStack WP are documented in this file.

## [0.1.4] - 2026-12-12

### Fixed
- **Phase 14 UFW/Fail2ban Server Lockout (`22`, `80`, `443`)**: Extracted `detect_ssh_port()` (eliminating `sshd -T | awk ... exit` SIGPIPE `22\n22` multiline bugs), enforced explicit numeric `80/tcp`, `443/tcp`, and SSH port verification in `configure_firewall_preserve()` before `ufw --force enable` (automatically rolling back `ufw disable` if any required port is missing), added `ignoreip = 127.0.0.1/8 ::1` + `nginx-limit-req` `maxretry = 15`/`findtime = 60` so verification probes do not ban SSH/HTTP/HTTPS across all ports, and added `detect_ssh_port()` unit test coverage.

## [0.1.3] - 2026-12-12

### Fixed (Multi-Site & Heavy-Site Optimization Pass)
- **True Per-Site OS User Isolation & `realpath_cache` Restoration**: Added `resolve_site_user()`, `ensure_site_system_user()`, `remove_site_system_user()`, and `apply_site_filesystem_permissions()` so each site runs under a dedicated `wp_<pool>` system user (`0750` dirs, `0640` files, `0600` `wp-config.php`, `www-data` in `wp_<pool>` group, `wp_<pool>` in `redis` group), with owner-aware `run_wp_cli()` (`1777` shared WP-CLI cache) and `ENABLE_OPEN_BASEDIR=false` by default to restore native PHP `realpath_cache_size = 16M`.
- **Fail2ban Multi-Site Nginx Jail Repair**: Overrode `backend = auto` on `[nginx-http-auth]` and `[nginx-limit-req]` in `/etc/fail2ban/jail.local` and watched both `/var/log/nginx/error.log` and `/var/www/*/logs/error.log` so per-site Nginx error logs actively trigger bans on Ubuntu 24.04/26.04 (`backend = systemd` default).
- **HTTP HSTS/Alt-Svc & Unknown-Host Isolation**: Converted HSTS and HTTP/3 `Alt-Svc` headers to scheme-gated `$https` maps (`$dazestack_hsts_header`, `$dazestack_alt_svc_*`) in `00-rate-limits.conf`, and added `write_nginx_default_catchall()` (`00-default-catchall.conf`) returning `444` on `:80` and `ssl_reject_handshake on` on `:443` (Nginx >= 1.19.4) for direct-IP/unknown-Host traffic.
- **Asset & Admin Rate-Limit Collision Fix**: Removed server-level `limit_req zone=wp_general`, raised `wp_general` to `50r/s`, and moved `limit_req zone=wp_general burst=60 nodelay;` strictly inside `location ~ \.php$`; raised `wp-login.php` `burst=5`.
- **Unplanned Auto-Tune Database Restarts & Stale Subshell Rebalancing**: Checksum-guarded MariaDB config writes inside `apply_auto_tuning()` (only restarting MariaDB when config actually changes), consolidated Nginx reloads, fixed `jq | while read` subshell variable scoping in `rebalance_php_pools()`, changed `run_nginx_auto_update()` to `reload || restart`, and defaulted `ENABLE_NGINX_AUTO_UPDATE=false`.
- **Live-Site Uploads Tar Resilience**: Updated `phase_automated_backups()` to ignore benign live-file read warnings (`--warning=no-file-changed`, exit `0`/`1`) and guarantee temporary unencrypted tar cleanup on encryption failure.

### Changed & Added (Multi-Site & SolarQna Workload Hardening)
- **Balanced Multi-Site RAM & Adaptive `pm = ondemand`**: Rebalanced MariaDB InnoDB allocation from 50% to `30%` on hosts > 2GB, scaled OPcache (`128M`–`512M` / `20k`–`100k` files / `32M`–`128M` JIT), increased `PHP_MAX_INPUT_VARS=5000` (Elementor/TablePress/SEO/bulk-page support), added MariaDB `tmp_table_size`/`max_heap_table_size`/`table_open_cache`/`wait_timeout=120`/`innodb_log_file_size`/`utf8mb4_unicode_520_ci`, and auto-switched pools to `pm = ondemand` (with 2x burst scaling) when 3+ sites are hosted.
- **Marketing Query Normalization & Cache Tuning**: Increased Nginx microcache zone to `128m`, scaled `NGINX_CACHE_MAX_SIZE` (`512m`/`2g`/`4g`), reduced `FASTCGI_CACHE_TTL_404` to `30s`, normalized tracking-only query params (`utm_*`, `fbclid`, `gclid`, etc.) into `$dazestack_cache_uri`, and added Wordfence `/wp-content/wflogs/` deny rules + `wordfence_verifiedHuman` cache bypass.
- **Redis LFU Eviction & Selective Flush**: Switched Redis `maxmemory-policy` to `allkeys-lfu`, disabled `FLUSHALL`, defaulted `ENABLE_REDIS_ACL=false` cleanly, and enabled `WP_REDIS_SELECTIVE_FLUSH` in `create_site()` and `upgrade-sites`.
- **Parallel WP-Cron & Project Memory (`AGENTS.md`)**: Upgraded `/usr/local/bin/dazestack-wp-cron.sh` (`write_wordpress_cron_script()`) to execute `wp cron event run --due-now` in parallel across sites (`xargs -0 -P 4`), wired everything into `upgrade-sites`/`delete-site`/`reset_stack_files()`, added `AGENTS.md`, and expanded `tests/test_safety_and_validation.sh`.

## [0.1.2] - 2026-12-07

### Fixed
- **Nginx `add_header` & HTTP/3 `Alt-Svc` Inheritance**: Extracted security headers + `Vary: Accept-Encoding` into `/etc/nginx/snippets/wordpress-security-headers.conf` and HTTP/3 `Alt-Svc` into `/etc/nginx/snippets/wordpress-http3-headers.conf`, injecting them across multi-line and single-line `location` blocks (while leaving non-SSL `server {}` blocks untouched and using portable `awk` server matching) so child `add_header` directives never drop HSTS, security headers, or HTTP/3 advertisements.
- **Nginx QUIC Multi-Vhost `reuseport` Crash**: Dynamically check for existing `reuseport` directives across active vhosts before patching HTTP/3, eliminating duplicate socket parameter crashes (`duplicate listen options for 0.0.0.0:443`) on multi-site SSL servers.
- **FastCGI Cache `Set-Cookie` & `HEAD` Poisoning Safety**: Added `$skip_cache_set_cookie` map on `$upstream_http_set_cookie` for WordPress auth/session/WooCommerce/PHPSESSID cookies and restricted `fastcgi_cache_methods` to `GET` only, preventing empty `HEAD` bodies or authenticated `Set-Cookie` headers from entering shared microcache.
- **Redis Unix Socket Parity & Credential Snooping Mitigation (`/proc`)**: Migrated Redis to Unix domain socket (`/run/redis/redis-server.sock`, `port 0`), configured `WP_REDIS_SCHEME "unix"` + `WP_REDIS_PATH` in `create_site()` and `upgrade-sites`, authenticated via `REDISCLI_AUTH` inside `redis_exec()`, piped MySQL queries via STDIN (`mysql <<< "$query"`), and added filesystem socket fallback to the backup script.
- **Vhost Injector, Multi-Vhost Discovery & Binary Cache Purge**: Fixed `update_vhost_fastcgi_cache()` `awk` injection on single-line `location` blocks, `#` comments, and multi-line opening braces; introduced `find_vhost_files_for_domain()` so both `upgrade-sites` and `upgrade-php` update split SSL/secondary vhosts; switched `purge_fastcgi_microcache_for_domain()` to `grep -arlZ` with port-aware key matching.
- **Bash `set -Eeuo pipefail`, SIGPIPE, & Safety Guards**: Fixed `((++ssl_candidates))` in `enable_http3_for_all_ssl_vhosts()`, eliminated 17 `| grep -q` pipeline traps via captured output + here-strings (`<<<`), protected `safe_cleanup()` against base directory deletion (`/var/www`, `/var/backups/dazestack-wp`, `/var/cache/nginx/microcache`), enforced `WP_MEMORY_LIMIT` bounds (`<= 512M`), and fixed WP system cron working directory context (`cd "$wp_root"`).
- **Origin Compression State Preservation**: Recorded caller-supplied env state (`_ENV_SET_*`) before assigning defaults so `auto-tune`, `compression-optimize`, and `upgrade-sites` preserve explicit `compression-enable-origin-brotli/zstd` and compression levels on disk.
- **Nginx Source Version State & Health Expectations**: Resolved `NGINX_SOURCE_VERSION` (default `latest-stable`) prior to recording `nginx-build.json`, and gated Check 7b module assertions in `phase_health_check()` on `NGINX_BUILD_*_REQUIRED` flags so disabling `ENABLE_ZSTD` does not penalize health checks.
- **Sury Repo, File Hygiene, & Debian Packaging Compliance**: Verified active `packages.sury.org/php` entry + keyring in `setup_sury_php_repo()`, fixed `check_php_package_availability()` Sury/native messages, removed duplicate `apt-get update` in `ensure_ondrej_php_preferred()`, replaced `/tmp/cloudflare-ips.conf.$$` with `mktemp`, added `rm -f` fallbacks after `shred`, separated `0755` dir / `0644` file permissions in `create_site()`, secured `/dev/shm` (`noexec,nosuid`), updated `debian/rules` to `/usr/sbin/dazestack-wp`, and cleaned `/etc/tmpfiles.d/nginx-cache.conf` + `/etc/nginx/snippets/wordpress-http3-headers.conf` in `reset_stack_files()`.

### Added
- **MariaDB 12.3 LTS Default & Official Repository**: Updated default `ENABLE_MARIADB_OFFICIAL_REPO=true` and `MARIADB_TARGET_VERSION="12.3"` (`r.mariadb.com/downloads/mariadb_repo_setup` with explicit `--os-type=ubuntu --os-version=<codename> --skip-maxscale --skip-tools` for both Ubuntu 24.04 `noble` and Ubuntu 26.04 `resolute`), with idempotent active-repo check and native fallback (skipping repo when targeting `11.4` on Ubuntu 26+).
- **Redis 8.x Latest Stable Default (`packages.redis.io/deb` DEB822)**: Updated default `ENABLE_REDIS_OFFICIAL_REPO=true`, standardized Redis APT setup to DEB822 (`/etc/apt/sources.list.d/redis.sources`) with active-repo check + `dists/<codename>/Release` probe (rolling back cleanly if `apt-get update` fails), enforced `supervised auto` + `daemonize no` + `/run/redis` ownership, and cleaned `mariadb*`/`redis*` APT sources in `remove_apt_sources()`.
- **OpenSSL 3.5/3.6 Capped `latest-stable` + Nginx/Zstd Fallback Updates**: Bounded `resolve_latest_openssl_ref()` (`official` vendor) to `openssl-3.[56].*` (resolving `openssl-3.6.5` cleanly while preventing breaking OpenSSL `4.x` checkouts), switched default `NGINX_QUIC_OPENSSL_REF_OFFICIAL` to `latest-stable` (fallback `openssl-3.6.5`), updated Nginx offline fallback to `1.30.8`, and updated Zstd offline fallback to `v1.6.0`.
- **Parallel AVIF & WebP Image Optimization by Default**: Upgraded `write_image_optimizer_script()` to multi-core parallel conversion via `xargs -0 -P` with concurrent per-file WebP + AVIF workers, `avifenc -j 1` oversubscription guard, `flock` lock (`/run/dazestack-wp-image-optimize.lock`), atomic `.tmp` writes with strict `< original` byte-size verification, `wordpress-http3-headers.conf` preservation in `wordpress-images.conf`, automatic script refresh on `upgrade-sites`/`auto-tune`/`optimize-images`, and configurable `IMAGE_OPTIMIZER_JOBS` / `IMAGE_OPTIMIZER_WEBP_QUALITY` / `IMAGE_OPTIMIZER_AVIF_SPEED`.
- **Standardized CLI/Cron Pathing, Timeouts & Split-Vhost Parity**: Linked `/usr/local/sbin/dazestack-wp -> /usr/sbin/dazestack-wp` when installed via `.deb` (avoiding stale shadowed binaries on `apt upgrade`) and made auto-tune/nginx-auto-update crons dynamically resolve the active binary; migrated `update_vhost_image_optimization()`, `cache_status_for_site()`, and `delete_site()` to `find_vhost_files_for_domain()` + domain microcache purge; added `curl` `--connect-timeout`/`--max-time` guards across all installers and removed partial failed `wp-cli.phar` downloads.
- **PHP 8.6 Default Runtime & Sury Repository**: Upgraded default `PHP_TARGET_VERSION` to `8.6` using Ondřej Surý's modern DEB822 repository (`packages.sury.org/php/`) for both Ubuntu 24.04 (`noble`) and Ubuntu 26.04 (`resolute`), while preserving native Ubuntu 26.04 fallback when `PHP_TARGET_VERSION=8.5`.
- **`upgrade-php [version]` Command**: In-place PHP runtime upgrade command that installs the target PHP release, configures `update-alternatives`, migrates all per-site PHP-FPM pools, updates all matching Nginx vhost `fastcgi_pass` Unix sockets (`find_vhost_files_for_domain()`) with `nginx -t` rollback safety, updates `INSTALLATION_RECORD.txt`, and stops the old FPM service.
- **`flush-cache [domain|--all]` Command**: Multi-tier cache purge pipeline clearing WordPress Redis object cache, transients, PHP OPcache / PHP-FPM reload, targeted domain (or global) FastCGI microcache files, and Nginx reload.
- **Interactive Menu & Summary Command Parity (`menu` options 25–28)**: Exposed `upgrade-php`, `flush-cache`, `cache-purge-check`, and bulk WP-CLI purge toggle (`wp-bulk-start`/`wp-bulk-finish`) in `show_menu()` / `menu_loop()`, and added `flush-cache`, `upgrade-php`, and `wp-bulk-run` to `phase_summary()`.
- **Zero-Byte Body Verification in Cache Probes**: Upgraded `cache-status` and `cache-deep-check` probes from `HEAD` to `GET` with HTTP status + byte-size verification (`EMPTY_BODY` / `WARN_EMPTY_BODY` when HTTP 200 returns `< 64` bytes).
- **Expanded Nginx Vhost Probe Shield & Cloudflare Playbook**: Blocked `wp-content/debug.log`, `wp-config.php.*`/backup variants, `wlwmanifest.xml`, common webshell/DB-admin probes, and PHP execution inside `wp-content/cache/` and `wp-content/backups*`; updated `/etc/dazestack-wp/cloudflare-recommended.txt`.
- **Automated Test Suite, Homebrew Formula & GitHub Actions CI**: Added `tests/test_safety_and_validation.sh`, `tests/test_php_package.sh`, `Formula/dazestack-wp.rb`, and `.github/workflows/ci.yml`.

## [0.1.1] - 2026-09-04

### Fixed
- **FastCGI 0-Byte Payload Truncation**: Resolved critical stream truncation in Nginx dynamic output filter chain behind CDNs (Cloudflare). Dynamic `brotli` and `zstd` modules are now disabled by default for FastCGI dynamic responses, while retaining standard high-performance native `gzip on;` on the origin.
- **Static Pre-Compressed Assets**: Retained direct kernel `sendfile` delivery for pre-compressed static assets (`brotli_static on;`, `zstd_static on;`) without FastCGI filter interference.
- **Ubuntu 26.04+ PPA Bypass**: Automatically skip `ppa:ondrej/php` and third-party Redis repositories on Ubuntu 26+ ("Resolute Raccoon") to consume canonical native packages (PHP 8.5, Redis 8.x), preventing APT `exit=100` errors.
- **PHP 8.5 OPcache Check**: Conditioned standalone `php-opcache` package validation to avoid false-positive failures on PHP 8.5+ where OPcache is compiled directly into PHP core.
- **OpenSSL GCC 15 Compilation**: Pinned official OpenSSL QUIC dependency to stable `openssl-3.5.1` LTS, avoiding unreleased OpenSSL 4.x breaking API changes under GCC 15 `-Werror`.
- **Nginx Cache Purge Dynamic Module**: Switched default `NGINX_CACHE_PURGE_REPO` to `nginx-modules/ngx_cache_purge.git` for native dynamic module (`auto/module`) compilation support.
- **Nginx Source Version Resolution**: Added explicit `resolve_nginx_source_version` at entry of `build_nginx_from_source()` to prevent 404s when `latest-stable` is passed.
- **Firewall & Jail Ordering**: Ensured UFW is enabled before starting Fail2ban to prevent `banaction = ufw` race conditions, and dynamically query active SSH port via `sshd -T`.

### Added
- **Origin Compression Toggles**: Added CLI commands `compression-enable-origin-brotli`, `compression-disable-origin-brotli`, `compression-enable-origin-zstd`, and `compression-disable-origin-zstd` for direct-to-origin setups without CDNs.
- **Enhanced Compression Status**: Updated `compression-status` diagnostic command to report active compression mode (`dynamic+static` vs `static-only; CDN-safe`).
- **CLI Setup Aliases**: Added `install`, `setup`, and `full-install` aliases to CLI main router for unattended deployments.
- **FastCGI Cache Header & Cookie Handling**: Added `fastcgi_ignore_headers Cache-Control Expires Set-Cookie;` and removed `$upstream_http_set_cookie` from `fastcgi_no_cache` so default WordPress headers and session/tracking cookies do not bypass full-page caching.
- **Persistent Microcache tmpfiles.d**: Installed `/etc/tmpfiles.d/nginx-cache.conf` (`0755` for `/var/cache/nginx`, `0700` for `/var/cache/nginx/microcache`) ensuring the directory survives OS maintenance and prevents 5-second lock timeout freezes.
- **Enlarged FastCGI Buffers in RAM**: Increased FastCGI buffers in `wordpress-security.conf` to `64 64k` (total 4MB), `fastcgi_buffer_size 128k`, `fastcgi_busy_buffers_size 256k`, and `fastcgi_temp_file_write_size 256k` to handle heavy WooCommerce and catalog pages directly in RAM without disk buffering.
- **Extended Microcache TTL**: Updated default `FASTCGI_CACHE_TTL` from `60s` to `10m` to prevent unnecessary cache evictions and database load on high-traffic sites while relying on instant event-driven purges.
- **Bulk Operation Purge Flood Prevention**: Added `wp-bulk-start`, `wp-bulk-finish`, and `wp-bulk-run` CLI commands and defaulted `purge_archive_on_edit = 0` in Nginx Helper to prevent catastrophic archive purge floods during large WP-CLI imports and cron jobs.

## [0.1.0] - 2026-09-04

### Added
- Official certified support for Ubuntu 26.04 LTS ("Resolute Raccoon") alongside Ubuntu 24.04 LTS in `check_os()`, runtime warnings, banner diagnostics, and documentation.
- Comprehensive native Linux kernel & multi-gigabit network stack tuning (`fs.file-max=2097152`, `vm.swappiness=10`, `vm.vfs_cache_pressure=50`, `vm.overcommit_memory=1`, 16MB dynamic TCP window scaling `net.ipv4.tcp_rmem`/`tcp_wmem`, keepalive tuning, Path MTU discovery `net.ipv4.tcp_mtu_probing=1`, and idle keepalive persistence `net.ipv4.tcp_slow_start_after_idle=0`).
- Modernized Systemd service sandboxing & high-concurrency drop-in overrides (`/etc/systemd/system/nginx.service.d/dazestack-limits.conf` and `/etc/systemd/system/php*-fpm.service.d/dazestack-limits.conf`) enforcing `LimitNOFILE=1048576`, `LimitNPROC=512000`, `TasksMax=infinity`, `PrivateTmp=true`, `ProtectSystem=full`, and `ProtectHome=read-only`.
- Support for official MariaDB 11.4 LTS repository deployment (`ENABLE_MARIADB_OFFICIAL_REPO=true`, `MARIADB_TARGET_VERSION=11.4`) with validated WordPress core compatibility through 2029.
- Support for official Redis LTS repository deployment (`ENABLE_REDIS_OFFICIAL_REPO=true`) with high-performance Unix domain socket integration (`unixsocket /run/redis/redis-server.sock`, `unixsocketperm 770`), `www-data` group membership, and kernel Transparent Huge Pages (THP) latency mitigation.
- Post-Quantum TLS 1.3 hybrid key exchange curve configuration (`X25519MLKEM768:X25519:prime256v1:secp384r1`) in Nginx TLS defaults for future-proof cryptographic handshakes.
- Optimized Nginx `ssl_buffer_size 8k` reducing Time-To-First-Byte (TTFB) latency on mobile and HTTP/2/HTTP/3 streams.
- Support for system OpenSSL vendor in Nginx HTTP/3 builds (`NGINX_QUIC_OPENSSL_VENDOR=system`) enabling native builds directly against Ubuntu 26.04's OpenSSL 3.4+ without external source fetching.
- TCP Fast Open (`net.ipv4.tcp_fastopen = 3`) in `/etc/sysctl.d/99-wp-performance.conf` saving 1 round-trip time (RTT) on client/server handshakes.
- PHP OPcache JIT tracing engine (`opcache.jit=tracing`, `opcache.jit_buffer_size=64M`) accelerating CPU-intensive WordPress and WooCommerce execution paths by 15-35%.
- Native UFW/nftables action (`banaction = ufw`) wired into Fail2ban default jail configuration for direct firewall kernel table filtering.
- Graceful official Ubuntu repository fallback for PHP packages (`ensure_ondrej_php_preferred`, `check_php_package_availability`) when `ppa:ondrej/php` is not detected or unavailable for newer Ubuntu releases.
- Production OPcache configuration and packaging (`php-opcache`) with 128MB memory allocation, accelerated file hashing, and timestamp revalidation.
- ccTLD awareness in `is_subdomain` preventing apex domains such as `.co.uk`, `.com.au`, and `.co.in` from being misclassified as subdomains.
- Automated unit test harness covering pure functions, parameter shielding under `set -u`, vendor normalization, and OS release verification logic (38 passing test cases).
- `BACKUP_INCLUDE_FILES` feature flag (defaults to `false`) enabling automated encrypted backups of `wp-content/uploads/` archives alongside database dumps.
- Dynamic Redis capacity scaling (`REDIS_MAX_DBS`, default 64) supporting 63 dedicated DBs.
- Automatic shared DB `0` fallback with isolated key prefixing (`WP_REDIS_PREFIX` and `WP_CACHE_KEY_SALT`) when dedicated Redis DBs are exhausted.
- Headless non-interactive `--force` / `-f` support for `delete-site` command.
- `REQUIRE_CACHE_PURGE_MODULE` feature flag (defaults to `ENABLE_CACHE_PURGE_MODULE`) for strict source-build enforcement.
- Cache purge source fallback support via `NGINX_CACHE_PURGE_REPO_FALLBACK`.
- `cache-purge-check` now prints build state, module file status, loader status, and build flags.
- Additional cache purge module source validation during Nginx source builds.
- `protocol-check [domain|--all]` command for deep HTTP/2/HTTP/3/QUIC readiness checks.
- `protocol-enforce [domain|--all]` command to enforce modern protocol directives across vhosts.

### Changed
- Modernized MariaDB database tuning (`write_mariadb_tuning`) for MariaDB 11.4 LTS by removing deprecated `query_cache_*` and static `innodb_log_file_size` directives in favor of native dynamic redo logging.
- Comprehensive defensive parameter expansion shielding (`${1:-}`, `${2:-}`, etc.) applied across all newly introduced and refactored functions (`run_logged_build_cmd`, `record_nginx_build_state`, `write_nginx_build_state`, `build_nginx_from_source`, `delete_site`, `menu_with_domain`, `menu_run_for_site_or_all`, `install_or_fallback_nginx_source`, `package_available`, `policy_has_ondrej_source`, `policy_has_ondrej_nginx_source`, `version_is_ge`, `openssl_tag_version`, `resolve_latest_openssl_ref`, `protocol_readiness_check`), guaranteeing complete immunity against unbound variable aborts under `set -u`.
- Refactored monolithic script architecture via in-memory deduplication: collapsed repetitive Nginx source compilation workflows (`run_logged_build_cmd`), unified pre-install APT state recovery (`sync_nginx_preinstall_state`), streamlined package policy parsing (`policy_candidate_matches_regex`), deduplicated dynamic module failure recovery (`disable_extracted_nginx_modules`), unified source rebuild and installation engines (`rebuild_nginx_core`, `install_or_fallback_nginx_source`), and consolidated CLI dispatch initialization checks (`require_initialized_and_root`), reducing redundant code by over 330 lines while maintaining 100% feature and test parity.
- Refactored `generate_secure_password` to mathematically guarantee exact requested length without truncate shortfalls.
- Added `:/tmp` to PHP-FPM pool `open_basedir` preventing plugin temporary file restriction failures.
- Corrected Nginx FastCGI cache purge directives to standard `fastcgi_cache_purge wordpress_cache <key>;` syntax in vhosts and upgrade scripts.
- Expanded `remove_old_backups` retention purging to cover `.tar.gz` and `.tar.gz.enc` uploads backups.
- Corrected atomic locking wait-time metric calculation from raw count to actual milliseconds (`$((waited * 500))ms`).
- Nginx source build now fails hard (no package fallback) when cache purge is explicitly required and not buildable.
- Documentation set refreshed for current command surface and operational checks.
- HTTP/2/HTTP/3 patching now resolves vhost files more reliably (including non-`.conf` naming patterns) and uses broader SSL listener detection.
- Licensing docs moved to an explicit dual-license open-core model with dedicated `COMMERCIAL_LICENSE.md` and `TRADEMARK.md`.
- Security reporting contact standardized to `hello@dazestack.com` (with legacy fallback retained).

### Documentation
- README restructured to a product-first flow while keeping operational and module-level references.
- Added canonical AGPLv3 text at `LICENSES/AGPL-3.0.txt` and linked from `LICENSE`.
- Updated FAQ with expanded Redis database capacity and shared key-space fallback details.

### Fixed
- Fixed WordPress system cron executing as `root` in `phase_wordpress_cron`; scheduled events now execute strictly under the unprivileged `www-data` user, eliminating privilege escalation exposure and file ownership corruption.
- Fixed infinite redirect loop (`ERR_TOO_MANY_REDIRECTS`) upon SSL certificate issuance by updating WordPress canonical `siteurl` and `home` database options to `https://$domain` via WP-CLI.
- Fixed Fail2ban daemon startup crash on Ubuntu 24.04 LTS by configuring `backend = systemd` in `jail.local`, eliminating dependence on the missing `/var/log/auth.log`.
- Fixed FastCGI microcache bypass on standard desktop browser reloads by removing `max-age=0` from `$skip_cache_cache_control`.
- Fixed Cloudflare real-IP updater blanking existing configuration during transient network/curl failures by adding a `set_real_ip_from` presence check before atomic commit.
- Fixed orphaned Certbot renewal failures following site deletion by calling `certbot delete --cert-name "$domain"` during `delete_site`.
- Fixed unbounded disk growth of WordPress site logs by adding `/var/www/*/logs/*.log` rotation rules to `phase_logrotate`.
- Fixed automated backups environment isolation by sourcing configuration files inside the cron runner so `BACKUP_INCLUDE_FILES` is honored headlessly.
- Fixed Redis performance health check in `phase_health_check` replacing non-terminating `--latency -c 10` with deterministic round-trip PING timing and timeout.
- Guarded unpassed positional parameters across entry functions to prevent `unbound variable` failures under `set -u`.
- Fixed Nginx syntax failure during purge module activation by providing correct zone name (`wordpress_cache`) and key argument to `fastcgi_cache_purge`.
- Fixed `delete-site` hanging on interactive `read` in non-interactive / headless CI environments.
- `safe_apt_install()` now snapshots `PIPESTATUS` before indexed access, preventing `set -u` failures such as `PIPESTATUS[1]: unbound variable`.
- Cache purge readiness diagnostics now expose configuration state more clearly during troubleshooting.

## [0.0.1] - 2026-02-01

### Added
- Initial DazeStack WP release.
- One-command Ubuntu 24.04+ WordPress LEMP installation.
- Per-site PHP-FPM isolation and Redis object caching.
- Encrypted credential storage and automated encrypted backups.
- Auto-tune engine, health checks, and modular phase runner.
- Cloudflare real IP integration and optional HTTP/3, Brotli, Zstd.

## [pre-0.0.1] - 2026-02-01

### Notes
- Legacy external audit (pre-release snapshot) reported severe issues.
- Many reported items were addressed before or by `0.0.1`; see `dazestack-wp-audit.md` for current status and mapping.
