# DazeStack WP - FAQ

## 1) Which OS versions are supported?
Ubuntu 24.04 LTS or newer.

## 2) Is this production-ready?
The project is designed for production use on supported Ubuntu versions, but you should still test in staging and follow your own rollout controls.

## 3) What PHP version is used?
Default target is `PHP 8.6` via Ondřej Surý's `packages.sury.org/php/` repository (supporting both Ubuntu 24.04 `noble` and Ubuntu 26.04 `resolute`). On PHP 8.5+, OPcache is built directly into core.

Override example (or use Ubuntu 26.04 native PHP 8.5):
```bash
PHP_TARGET_VERSION=8.5 sudo bash dazestack-wp.sh
```
Upgrade an existing DazeStack WP server in-place:
```bash
sudo bash dazestack-wp.sh upgrade-php 8.6
```

## 4) How many sites can I host by default?
Redis DB allocation scales dynamically with `REDIS_MAX_DBS` (default 64, supporting 63 dedicated DBs). If dedicated databases are exhausted, DazeStack WP automatically falls back to shared DB `0` using isolated domain key prefixing (`WP_REDIS_PREFIX` and `WP_CACHE_KEY_SALT`), removing any hard site limits beyond physical hardware capacity.

## 5) Where are credentials stored?
Encrypted under:

```text
/root/.dazestack-wp/
```

View with:
```bash
sudo bash dazestack-wp.sh show-credentials example.com
```

## 6) What gets backed up?
AES-256-CBC encrypted database dumps for all `wp_*` databases at `/var/backups/dazestack-wp/`. When `BACKUP_INCLUDE_FILES=true` is set, encrypted `tar.gz` archives of each site's `wp-content/uploads` directory are also created (tolerating benign live-file changes via `tar --warning=no-file-changed`).

## 7) How do I enable SSL later?
After DNS is live:

```bash
sudo bash dazestack-wp.sh enable-ssl example.com
```

## 8) Does it support HTTP/3, Brotli, Zstd?
Yes, when supported by your Nginx build/module availability. For origin stability and to prevent FastCGI buffer truncation (0-byte payload) behind reverse proxies/CDNs (like Cloudflare), native gzip is used by default for dynamic responses, while Brotli and Zstandard serve static pre-compressed files (`brotli_static on;`, `zstd_static on;`). Dynamic compression can be toggled via `compression-enable-origin-brotli` and `compression-enable-origin-zstd` if running direct-to-origin without a CDN.

## 9) How do I check cache health?

```bash
sudo bash dazestack-wp.sh cache-status --all
sudo bash dazestack-wp.sh cache-deep-check example.com
```

## 10) What is `cache-purge-check` for?
It validates cache purge readiness by checking:

- build state (`source`/`success`)
- module file presence (`ngx_http_cache_purge_module.so`)
- loader conf in `/etc/nginx/modules-enabled`
- runtime deep-check availability

Run:

```bash
sudo bash dazestack-wp.sh cache-purge-check
```

## 11) I see build state success, but purge module is false. Why?
Build state can be stale from earlier builds. Use `cache-purge-check` to validate actual module + loader + runtime state, then rebuild from source with strict purge flags if needed.

## 12) How do I force cache purge module in source build?

```bash
sudo ENABLE_CACHE_PURGE_MODULE=true \
REQUIRE_CACHE_PURGE_MODULE=true \
NGINX_CACHE_PURGE_REPO=https://github.com/nginx-modules/ngx_cache_purge.git \
NGINX_CACHE_PURGE_REF=master \
LOG_FILE_OUTPUT_ENABLED=true \
bash dazestack-wp.sh nginx-source-build 1.30.8 --auto
```

## 13) I got `PIPESTATUS[1]: unbound variable`. What does it mean?
That was a known pipeline-status handling bug in earlier script revisions under `set -u`. The latest revision fixes it in `safe_apt_install()` by snapshotting `PIPESTATUS` safely.

## 14) Where are logs?

- Installer logs: `/var/log/dazestack-wp/`
- Site logs: `/var/www/<domain>/logs/`

## 15) How do I update Nginx after source build?

```bash
sudo bash dazestack-wp.sh rebuild-nginx
sudo bash dazestack-wp.sh nginx-auto-update --status
sudo bash dazestack-wp.sh nginx-auto-update --run
```

## 16) Can I integrate Cloudflare?
Yes. Refresh IP allowlists with:

```bash
sudo bash dazestack-wp.sh update-cloudflare-ips
```

Recommended settings file:

```text
/etc/dazestack-wp/cloudflare-recommended.txt
```

## 17) How do I uninstall everything?

```bash
sudo bash dazestack-wp.sh factory-reset --force
```

This is destructive and removes stack/data/config.

## 18) Where is full version history?
In `CHANGELOG.md`.

## 19) How do I deeply verify and enforce HTTP/2 + HTTP/3 for all domains?
Use the new protocol commands:

```bash
sudo bash dazestack-wp.sh protocol-check --all
sudo bash dazestack-wp.sh protocol-enforce --all
```

You can target one domain too:

```bash
sudo bash dazestack-wp.sh protocol-check example.com
sudo bash dazestack-wp.sh protocol-enforce example.com
```

`protocol-check` reports config + local origin probes (ALPN and Alt-Svc via `127.0.0.1` SNI/resolve), so Cloudflare edge behavior does not hide origin protocol gaps.

## 20) What license model does DazeStack WP use?
DazeStack WP uses a dual-license open-core model:

- AGPLv3 open-source path (see `LICENSE` and `LICENSES/AGPL-3.0.txt`)
- Commercial license path (see `COMMERCIAL_LICENSE.md`)

## 21) How does v0.1.3 isolate and scale multiple WordPress sites on one VPS?
- **Per-site OS user isolation (`ENABLE_SITE_USER_ISOLATION=true`):** Each site runs under its own `nologin` Linux user `wp_<pool>` (`0750` directories, `0640` files, `0600` `wp-config.php`), with `www-data` added to `wp_<pool>` and `wp_<pool>` added to `redis`. `ENABLE_OPEN_BASEDIR` defaults to `false` so PHP's `realpath_cache_size = 16M` stays fast without cross-site file access.
- **Adaptive FPM & memory tuning:** `PHP_PM_MODE=auto` switches pools from `dynamic` (1–2 sites) to `ondemand` (2x burst ceiling) at `3+` sites; `PHP_MAX_INPUT_VARS` defaults to `5000`; MariaDB reserves `30%` RAM for InnoDB (>2 GB hosts) with `utf8mb4_unicode_520_ci`; Redis uses `allkeys-lfu` eviction with `WP_REDIS_SELECTIVE_FLUSH=true`; and WP-Cron runs in parallel (`xargs -P 4`) via `wp cron event run --due-now`.

## 22) How does FastCGI cache handle ads/marketing URLs, 404s, Wordfence, and unknown Hosts?
- `FASTCGI_ALLOW_MARKETING_QUERY_CACHE=true` strips tracking-only parameters (`utm_*`, `fbclid`, `gclid`, `gbraid`, `wbraid`, `msclkid`, `_ga`, `_gl`, `mc_cid`, `mc_eid`, `ref`, `source`) from the microcache key (`$dazestack_cache_uri`), while search/WooCommerce query parameters still bypass cache.
- `FASTCGI_CACHE_TTL_404` defaults to `30s`; `/wp-content/wflogs/` is blocked; rate limiting (`50r/s`, `burst=60`) is scoped inside `location ~ \.php$`; unknown Hosts are dropped by `/etc/nginx/sites-available/00-default-catchall.conf`; and Fail2ban Nginx jails use `backend = auto` over both `/var/log/nginx/error.log` and `/var/www/*/logs/error.log`.

Trademark and branding usage rules are documented in `TRADEMARK.md`.
