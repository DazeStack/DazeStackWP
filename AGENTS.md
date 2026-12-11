# AGENTS.md — DazeStack WP Agent & Engineering Memory

This file is the canonical project memory for AI agents and maintainers working on **DazeStack WP** (`dazestack-wp.sh`). Read this before editing to preserve architectural invariants and avoid redundant full-file reads.

## Repository Layout
- `dazestack-wp.sh`: Single-file Bash LEMP + WordPress provisioning CLI and installer (13 sections).
- `tests/test_safety_and_validation.sh`: Pure-function unit tests (Bash 4+ required).
- `tests/test_php_package.sh`: PHP repo/package helper tests.
- `debian/rules`, `debian/changelog`, `debian/control`: Debian packaging (`dazestack-wp` installs strictly to `/usr/sbin/dazestack-wp`, never `/usr/local`).
- `Formula/dazestack-wp.rb`: Homebrew formula.
- `.github/workflows/ci.yml`: CI checks (LF check, syntax check, unit tests, Debian policy + `dpkg-buildpackage -S`).

## Hard Engineering Invariants
1. **Strict Bash (`set -Eeuo pipefail`)**:
   - Never use `((var++))` when `var` may be `0` (returns exit code `1`); use `((++var))`.
   - Never pipe multi-line output directly into `grep -q` (`cmd | grep -q ...`) under `pipefail`—closing the read pipe triggers `SIGPIPE` (`141`) in `cmd`. Capture output or check via `grep -q ... <<< "$out"`.
   - Avoid subshell pipelines (`cmd | while read`) when mutating variables; use `while read ... < <(cmd)`.
   - All tracked text files must use LF line endings (no CRLF).
2. **Resource & Test Bounds**:
   - `PHP_MEMORY_LIMIT` calculated by `calculate_system_resources()` MUST stay within `128M`, `256M`, or `512M` (`tests/test_safety_and_validation.sh` enforces this).
   - `debian/rules` must NOT reference `usr/local`.
   - All `curl` calls must enforce `--connect-timeout` and `--max-time`.
3. **Multi-Site Isolation & PHP-FPM Pools**:
   - When `ENABLE_SITE_USER_ISOLATION=true` (default), each site runs under a dedicated nologin system user `wp_<pool>` (`resolve_site_user` / `ensure_site_system_user`, capped at 32 chars with deterministic hash suffix if truncated).
   - `www-data` is added to group `wp_<pool>` (allowing Nginx static reads via `0750`/`0640` permissions while keeping `wp-config.php` at `0600` unreadable to `www-data` and other sites). Each `wp_<pool>` user is added to group `redis` to access `/run/redis/redis-server.sock`.
   - `ENABLE_OPEN_BASEDIR` defaults to `false` when per-site OS isolation is active so PHP's `realpath_cache_size = 16M` operates without open_basedir degradation.
   - `PHP_PM_MODE=auto` selects `pm = dynamic` for 1–2 sites and `pm = ondemand` (`process_idle_timeout = 10s`, 2x burst ceiling) at 3+ sites.
   - `PHP_MAX_INPUT_VARS` defaults to `5000` (required for Elementor/TablePress/SEO/WooCommerce forms).
4. **Nginx Multi-Vhost, Header & FastCGI Cache Rules**:
   - `/etc/nginx/conf.d/00-rate-limits.conf` defines `wp_login` (`5r/m`), `wp_general` (`50r/s`), and scheme-gated header maps (`$dazestack_hsts_header`, `$dazestack_alt_svc_h3`, `$dazestack_alt_svc_h3_29`, `$dazestack_alt_svc_hq`) so HTTP vhosts automatically omit HSTS/Alt-Svc while SSL vhosts emit them.
   - `/etc/nginx/sites-available/00-default-catchall.conf` rejects unknown Host headers (`return 444` on `:80`, `ssl_reject_handshake on` on `:443` when Nginx >= 1.19.4).
   - Rate limiting (`limit_req zone=wp_general burst=60 nodelay;`) is scoped inside `location ~ \.php$` ONLY—never at the server root where static CSS/JS/image bursts cause HTTP 429 errors. `/wp-login.php` uses `burst=5 nodelay`.
   - `/wp-content/wflogs/` (Wordfence firewall logs/rules) is explicitly denied in vhosts.
   - Dynamic origin `brotli`/`zstd` remain `off` by default behind CDNs (native `gzip on;` + `brotli_static on;` + `zstd_static on;` avoid FastCGI 0-byte truncation).
   - `FASTCGI_ALLOW_MARKETING_QUERY_CACHE=true` strips tracking-only query strings (`utm_*`, `fbclid`, `gclid`, `gbraid`, `wbraid`, `msclkid`, `_ga`, `_gl`, `mc_cid`, `mc_eid`, `ref`, `source`) via `$dazestack_cache_uri`, while `404` TTL defaults to `30s`.
   - Always discover split/SSL vhosts with `find_vhost_files_for_domain()`, never hardcode a single `.conf` path, and guard `reuseport` against duplicate `listen ... quic reuseport` across vhosts.
5. **MariaDB, Redis, Cron, Backups & Fail2ban**:
   - MariaDB 12.3 LTS reserves `30%` RAM for InnoDB buffer pool on hosts > 2GB, uses `utf8mb4_unicode_520_ci`, and `apply_auto_tuning()` checksum-guards `/etc/mysql/mariadb.conf.d/99-wordpress-perf.cnf` before restarting MariaDB.
   - Redis 8.x binds strictly to Unix socket (`/run/redis/redis-server.sock`, `port 0`), uses `allkeys-lfu`, disables `FLUSHALL` (`rename-command FLUSHALL ""`), defaults `ENABLE_REDIS_ACL=false`, and sets `WP_REDIS_SELECTIVE_FLUSH=true` per site.
   - WP-Cron runner (`/usr/local/bin/dazestack-wp-cron.sh`) executes due events in parallel (`xargs -0 -P 4`) as each site's owning user using `wp cron event run --due-now`.
   - Fail2ban Nginx jails (`[nginx-http-auth]`, `[nginx-limit-req]`) explicitly override `backend = auto` and monitor both `/var/log/nginx/error.log` and `/var/www/*/logs/error.log`.
   - Upload tar backups tolerate live file modifications (`tar --warning=no-file-changed`, exit codes `0` or `1`) and clean unencrypted temp files on error.
6. **Nginx Source Auto-Update**:
   - `ENABLE_NGINX_AUTO_UPDATE` defaults to `false` (manual opt-in) to avoid unattended source rebuilds, and reloads cleanly (`reload || restart`).

## Codebase Navigation (Graphify)
- Use `PATH="$HOME/.local/bin:$PATH" graphify def|callers|callees|outline|query` against `graphify-out/graph.json` before `read_file` slices (`.agents/rules/graphify.md` defines the full workflow).
- Rebuild AST-only with zero LLM tokens: `GRAPHIFY_BACKEND=none PATH="$HOME/.local/bin:$PATH" graphify update . --no-cluster` or `graphify extract . --code-only`.

## Verification Commands
```bash
bash -n dazestack-wp.sh
bash -n tests/test_safety_and_validation.sh tests/test_php_package.sh
bash tests/test_safety_and_validation.sh
bash tests/test_php_package.sh
git grep -I -l $'\r' || true
```
