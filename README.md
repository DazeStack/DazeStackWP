# DazeStack WP

<p align="center">
  <strong>Laze while your WordPress stack builds itself.</strong>
</p>

<p align="center">
  <img alt="Release" src="https://img.shields.io/badge/release-v0.1.3-blue?style=for-the-badge">
  <img alt="Ubuntu" src="https://img.shields.io/badge/ubuntu-24.04%20%7C%2026.04%20LTS-E95420?style=for-the-badge">
  <img alt="Nginx" src="https://img.shields.io/badge/nginx-HTTP%2F3%20QUIC-009639?style=for-the-badge&logo=nginx&logoColor=white">
  <img alt="Post Quantum TLS" src="https://img.shields.io/badge/TLS%201.3-Post--Quantum%20(ML--KEM)-0f766e?style=for-the-badge">
  <img alt="MariaDB" src="https://img.shields.io/badge/mariadb-12.3%20LTS-C0765A?style=for-the-badge&logo=mariadb&logoColor=white">
  <img alt="Redis" src="https://img.shields.io/badge/redis-8.x%20Unix%20Socket-dc2626?style=for-the-badge&logo=redis&logoColor=white">
  <img alt="PHP" src="https://img.shields.io/badge/php-8.5%20%7C%208.6%20JIT-777BB4?style=for-the-badge&logo=php&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/license-AGPLv3%20%2B%20Commercial-black?style=for-the-badge">
</p>

<p align="center">
  DazeStack WP is part of the DazeStack series: automation-first tooling for production-grade WordPress operations.
</p>

<p align="center">
  <img alt="DazeStackWP Banner" src="https://capsule-render.vercel.app/api?type=waving&color=0:0f172a,35:1e293b,100:0b3b2e&height=230&section=header&text=DazeStack%20WP&fontSize=54&fontColor=ffffff&desc=Production-ready%20WordPress%20LEMP%20Automation&descAlignY=66">
</p>

```text
+--------------------------------------------------------------------------------+
|                                DAZESTACK WP                                    |
|                One command to provision and manage WordPress LEMP             |
|          Per-site isolation | Caching | SSL | Backups | Diagnostics           |
+--------------------------------------------------------------------------------+
```

## Navigation

<p align="center">
  <a href="#why-dazestack-wp">Why</a> •
  <a href="#what-dazestack-wp-aims-to-deliver">Aims</a> •
  <a href="#feature-highlights-stacked-view">Features</a> •
  <a href="#performance-and-caching">Performance</a> •
  <a href="#security-model">Security</a> •
  <a href="#modern-and-optional-optimizations">Optimizations</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#command-reference-with-explanations">Commands</a> •
  <a href="#cloud-and-provider-readiness">Cloud</a>
</p>

| Product | Product | Product |
|---|---|---|
| [Why DazeStack WP](#why-dazestack-wp) | [What DazeStack WP Aims to Deliver](#what-dazestack-wp-aims-to-deliver) | [Feature Highlights](#feature-highlights-stacked-view) |
| [Performance and Caching](#performance-and-caching) | [Security Model](#security-model) | [Modern and Optional Optimizations](#modern-and-optional-optimizations) |
| [What Gets Installed](#what-gets-installed-in-simple-words) | [System Requirements](#system-requirements) | [Cloud and Provider Readiness](#cloud-and-provider-readiness) |
| [Quick Start](#quick-start) | [CLI Usage](#cli-usage) | [Command Reference](#command-reference-with-explanations) |
| [Architecture Snapshot](#architecture-snapshot) | [Important Paths](#important-paths) | [Documentation](#documentation) |
| [Interactive Menu](#interactive-menu-experience) | [Module Sections](#module-sections-from-the-codebase) | [Automation-Friendly](#automation-friendly) |
| [Licensing](#licensing-open-core) | [Trademark](#trademark) | [Support and Contact](#support-and-contact) |

## Why DazeStack WP

WordPress setup looks simple until production expectations appear: isolation, caching, SSL, backups, tuning, diagnostics, and repeatable operations.

DazeStack WP reduces manual work by giving you a practical automation baseline for Ubuntu 24.04 and 26.04 LTS.

- `✅` Provision full WordPress LEMP stacks quickly
- `✅` Isolate sites to reduce cross-site blast radius
- `✅` Use production-minded defaults from day one
- `✅` Operate with built-in diagnostics and maintenance commands

## DazeStack Philosophy

<p align="center">
  <img alt="Philosophy" src="https://img.shields.io/badge/DazeStack%20Philosophy-Automation%20first-0b3b2e?style=for-the-badge">
</p>

> Build once. Repeat forever.
>
> Stop spending human effort on repetitive setup tasks.
> Use automation to produce reliable, secure, and consistent server outcomes.

DazeStack WP applies this philosophy to WordPress operations and acts as a foundation for future DazeStack modules and cloud workflows.

## What DazeStack WP Aims to Deliver

<table>
  <tr>
    <td>
      <strong>Speed</strong><br>
      Provision faster with a guided command-driven workflow.
    </td>
    <td>
      <strong>Consistency</strong><br>
      Build repeatable environments with predictable behavior.
    </td>
    <td>
      <strong>Safety</strong><br>
      Apply isolation, encryption, and operational hardening defaults.
    </td>
  </tr>
  <tr>
    <td>
      <strong>Observability</strong><br>
      Use health, cache, protocol, and compression diagnostics.
    </td>
    <td>
      <strong>Scalability</strong><br>
      Manage many sites with standardized operations.
    </td>
    <td>
      <strong>Cloud Readiness</strong><br>
      Prepare for template-based one-command server launches.
    </td>
  </tr>
</table>

## Who This Is For

- `🏢` Agencies managing multiple client WordPress sites
- `👨‍💻` Developers who want less setup toil and more build velocity
- `⚙️` DevOps teams standardizing WordPress delivery
- `☁️` Cloud users creating reproducible VPS/server templates
- `🧱` Hosting builders packaging managed WordPress offerings

## Feature Highlights (Stacked View)

<table>
  <tr>
    <td width="33%">
      <strong>Provisioning</strong><br><br>
      One-command install<br>
      Interactive menu + CLI mode<br>
      Phase runner architecture
    </td>
    <td width="33%">
      <strong>Isolation</strong><br><br>
      Per-site PHP-FPM pools<br>
      Per-site Redis DB allocation<br>
      Site-level service boundaries
    </td>
    <td width="33%">
      <strong>Performance</strong><br><br>
      Nginx source-build lifecycle<br>
      FastCGI microcache diagnostics<br>
      Brotli, Zstd, and gzip tuning
    </td>
  </tr>
  <tr>
    <td width="33%">
      <strong>Security</strong><br><br>
      Encrypted credentials<br>
      Encrypted backup workflow<br>
      UFW + fail2ban baseline
    </td>
    <td width="33%">
      <strong>Operations</strong><br><br>
      health-check and auto-tune<br>
      protocol-check and enforce<br>
      cache deep checks and reporting
    </td>
    <td width="33%">
      <strong>Extensibility</strong><br><br>
      upgrade-sites path<br>
      cloud/provider growth path<br>
      DazeStack ecosystem alignment
    </td>
  </tr>
</table>

## Performance and Caching

<p align="center">
  <img alt="FastCGI Microcache" src="https://img.shields.io/badge/FastCGI-Microcache-0f766e?style=for-the-badge">
  <img alt="Redis Object Cache" src="https://img.shields.io/badge/Redis-Object%20Cache-dc2626?style=for-the-badge&logo=redis&logoColor=white">
  <img alt="Adaptive Tuning" src="https://img.shields.io/badge/Auto--Tune-Adaptive-1d4ed8?style=for-the-badge">
  <img alt="Compression Optimizer" src="https://img.shields.io/badge/Compression-Optimizer-6d28d9?style=for-the-badge">
</p>

DazeStack WP ships with multiple performance modules enabled and wired together out of the box.

### Out-of-the-Box Performance Stack

| Layer | What is configured |
|---|---|
| Nginx request path | Native HTTP/3 QUIC (`quic_gso`, `quic_retry`), unknown-Host `00-default-catchall.conf` drop, FastCGI microcache zone (`128m`), cache lock, stale serving |
| Cache safety | Bypass maps for cookies, auth headers, request method, query args (with marketing-param `utm_*`/`fbclid`/`gclid` normalization), `404` 30s TTL, cache-control/pragma |
| Object cache | High-throughput Unix domain socket (`/run/redis/redis-server.sock`), `allkeys-lfu` eviction, `FLUSHALL` disabled, `WP_REDIS_SELECTIVE_FLUSH`, per-site DB allocation (DB 1-63, DB 0 fallback) |
| Compression | Origin dynamic defaults to Gzip (CDN-safe); static pre-compressed `.br` / `.zst` / `.gz` enabled via `sendfile` + optional origin dynamic toggles |
| Header preservation | Dedicated `/etc/nginx/snippets/wordpress-security-headers.conf` & HTTP/3 `wordpress-http3-headers.conf` with scheme-gated `$dazestack_hsts_header` / `$dazestack_alt_svc_*` maps across SSL/HTTP locations |
| Image optimization | Parallel AVIF & WebP generation enabled by default (`ENABLE_IMAGE_OPTIMIZATION=true`, auto-scaled multi-core workers, atomic writes, `flock` concurrency guard) with Nginx `Accept` content negotiation |
| Runtime & Isolation | Per-site OS user isolation (`wp_<pool>`, `0750`/`0640`/`0600`), adaptive `pm=ondemand` for 3+ sites, scaled OPcache/JIT (`128M`–`512M`) + `realpath_cache_size=16M` + `max_input_vars=5000` for PHP 8.5/8.6 |
| Kernel & Network tuning | Multi-gigabit sysctl buffers (16MB), BBRv3 / BBR, TCP Fast Open (RFC 7413), PMTU probing, idle persistence |
| Modern Cryptography | Post-Quantum TLS 1.3 key exchange (`X25519MLKEM768`), OpenSSL 3.5/3.6 support, 8k low-latency SSL buffers |
| Database layer | MariaDB 12.3 LTS (30% RAM allocation >2GB, `utf8mb4_unicode_520_ci`, dynamic `tmp_table_size` / `table_open_cache` / redo logging, checksum-guarded restarts) |
| Systemd & Cron | Drop-in unit overrides (1M+ FDs, `PrivateTmp`, `ProtectSystem=full`), parallel `wp cron event run --due-now` (`xargs -P 4`), multi-site Fail2ban (`backend=auto`) |

```text
REQUEST -> NGINX -> [FASTCGI MICROCACHE]
                     | cache key: $scheme$host$dazestack_cache_uri
                     | lock + stale + marketing query normalization
                     v
                 PHP-FPM (per-site wp_<pool> user, dynamic/ondemand) -> MariaDB 12.3
                     |
                     +-> Redis 8.x object cache (Unix socket, LFU, per-site DB)
RESPONSE <- compression pipeline (gzip origin dynamic; static .br/.zst/.gz precompressed)
```

### Performance and Cache Diagnostics

| Command | Purpose |
|---|---|
| `cache-status` | Per-site cache activity (HIT/MISS/BYPASS visibility) |
| `cache-deep-check` | Anonymous/query/cookie probe behavior validation |
| `cache-purge-check` | Source-build + purge module + loader wiring verification |
| `compression-status` | Active gzip/brotli/zstd status and levels |
| `compression-optimize` | Applies `auto`, `balanced`, `aggressive`, or `low-cpu` profile |
| `auto-tune` | Recalculates stack tuning from host resources |
| `rebalance-pools` | Re-sizes PHP-FPM pools for current site mix |

## Security Model

<p align="center">
  <img alt="Security" src="https://img.shields.io/badge/Security-Default%20by%20Design-1f2937?style=for-the-badge">
</p>

Security baseline is applied through isolation, encryption, hardened defaults, and safer operational flows.

- Per-site PHP-FPM boundaries reduce cross-site impact
- Sensitive outputs use encrypted credential handling
- Database backups are encrypted before storage
- Nginx hardening and request control defaults are applied
- UFW + fail2ban baseline supports host-level defense
- Security disclosure and handling are documented in `SECURITY.md`

## Modern and Optional Optimizations

### Modern Protocol/Compression Features

<p align="center">
  <img alt="HTTP/3" src="https://img.shields.io/badge/HTTP%2F3-Ready-0ea5e9?style=for-the-badge&logo=nginx&logoColor=white">
  <img alt="QUIC" src="https://img.shields.io/badge/QUIC-Enabled-1d4ed8?style=for-the-badge&logo=cloudflare&logoColor=white">
  <img alt="Brotli" src="https://img.shields.io/badge/Brotli-Supported-16a34a?style=for-the-badge&logo=googlechrome&logoColor=white">
  <img alt="Zstd" src="https://img.shields.io/badge/Zstd-Supported-334155?style=for-the-badge">
  <img alt="WebP AVIF" src="https://img.shields.io/badge/AVIF%20%2F%20WebP-Image%20Optimization-f97316?style=for-the-badge&logo=wordpress&logoColor=white">
</p>

- HTTP/3 and QUIC (where build/runtime support exists)
- Brotli and Zstd (source-build support)
- HTTP/2 and protocol enforcement tooling

### Optional Enhancements

- CDN rewrite integration (`cdn-enable`, `cdn-disable`, `cdn-status`)
- Cloudflare real-IP sync (`update-cloudflare-ips`)
- Parallel AVIF/WebP generation enabled by default + on-demand (`optimize-images`)
- Scheduled Nginx source auto-update workflows

## What Gets Installed (In Simple Words)

DazeStack WP installs a complete WordPress hosting foundation, not just WordPress files. It wires your web server, runtime, database, cache, SSL, and maintenance tooling so the stack works as a single system from day one.

At the front, Nginx receives traffic, serves static files quickly, and handles TLS termination. Behind it, PHP-FPM executes WordPress code with per-site pool isolation, so one noisy site does not degrade every other site.

MariaDB stores all WordPress data (content, users, options, plugin/theme data), while Redis accelerates repeated object lookups to improve admin and frontend responsiveness. Certbot + Let's Encrypt manage HTTPS certificate issuance and renewal so secure transport stays automated.

Operationally, DazeStack WP adds diagnostics and lifecycle commands: health checks, tuning, protocol checks, cache checks, backup routines, and maintenance flows. The result is a production-style platform you can operate using one command interface.

```text
                DAZESTACK WP STACK INFOGRAPHIC

  [ Internet Visitors ]
           |
           v
  +---------------------+        TLS 1.3 (Post-Quantum ML-KEM) + HTTP/3 QUIC
  |        NGINX        |----------------------------------------------------+
  +---------------------+                                                    |
           |                                                                  |
           v                                                                  |
  +---------------------+        per-site isolated workers (OPcache JIT)     |
  |       PHP-FPM       |                                                    |
  +---------------------+                                                    |
      |                |                                                     |
      v                v (Zero-Overhead Unix Socket)                         |
+-------------+   +-------------+                                            |
| MariaDB 12.3|   |  Redis 8.x  |  <--- object caching (25-40% faster) ------+
+-------------+   +-------------+
      |
      v
  +---------------------+
  |  WordPress Sites    |
  +---------------------+
           |
           v
  +---------------------+
  | Backups + Health +  |
  | Tune + Diagnostics  |
  +---------------------+
```

## System Requirements

Certified for **Ubuntu 24.04 LTS (Noble Numbat)** and **Ubuntu 26.04 LTS (Resolute Raccoon)** with root/sudo access.

| Tier | CPU | RAM | Disk | Best For |
|---|---|---|---|---|
| Minimal | 1 vCPU | 512MB to 1GB | 5GB+ | Learning, test installs, low traffic |
| Recommended | 2 vCPU | 2GB to 4GB | 10GB+ SSD | Most production small-to-medium sites |
| Best | 4+ vCPU | 8GB+ | 25GB+ SSD/NVMe | Multi-site hosting, heavier plugins, high traffic |

Network access is required for package installs, TLS certificate flows, and source-build workflows.

## Cloud and Provider Readiness

DazeStack WP is designed for VPS/cloud launches and future copy-paste install recipes.

### Providers

- [UpCloud](https://signup.upcloud.com/?promo=47N5Q6)
- [Cloudways](https://www.cloudways.com/en/?id=37017)
- [WP Engine](https://www.wqwln8trk.com/35WQKDHRL/724Q1H9KF/?source_id=github&sub1=dazestackwp)
- [AWS EC2](https://aws.amazon.com/ec2/)
- [DigitalOcean](https://www.digitalocean.com/)
- [Hetzner Cloud](https://www.hetzner.com/cloud)
- [Hostinger](https://www.hostinger.com/)
- [Kamatera](https://www.kamatera.com/)
- [IONOS](https://www.ionos.com/)

<table>
  <tr>
    <td align="center">
      <a href="https://signup.upcloud.com/?promo=47N5Q6"><img alt="UpCloud" src="assets/providers/upcloud.png" width="64"><br>UpCloud</a>
    </td>
    <td align="center">
      <a href="https://www.cloudways.com/en/?id=37017"><img alt="Cloudways" src="assets/providers/cloudways.png" width="64"><br>Cloudways</a>
    </td>
    <td align="center">
      <a href="https://www.wqwln8trk.com/35WQKDHRL/724Q1H9KF/?source_id=github&sub1=dazestackwp"><img alt="WP Engine" src="assets/providers/wpengine.png" width="64"><br>WP Engine</a>
    </td>
  </tr>
  <tr>
    <td align="center">
      <a href="https://aws.amazon.com/ec2/"><img alt="AWS" src="assets/providers/aws.png" width="64"><br>AWS EC2</a>
    </td>
    <td align="center">
      <a href="https://www.digitalocean.com/"><img alt="DigitalOcean" src="assets/providers/digitalocean.png" width="64"><br>DigitalOcean</a>
    </td>
    <td align="center">
      <a href="https://www.hetzner.com/cloud"><img alt="Hetzner" src="assets/providers/hetzner.png" width="64"><br>Hetzner</a>
    </td>
  </tr>
  <tr>
    <td align="center">
      <a href="https://www.hostinger.com/"><img alt="Hostinger" src="assets/providers/hostinger.png" width="64"><br>Hostinger</a>
    </td>
    <td align="center">
      <a href="https://www.kamatera.com/"><img alt="Kamatera" src="assets/providers/kamatera.png" width="64"><br>Kamatera</a>
    </td>
    <td align="center">
      <a href="https://www.ionos.com/"><img alt="IONOS" src="assets/providers/ionos.png" width="64"><br>IONOS</a>
    </td>
  </tr>
</table>

### Planned Copy-Paste Launch Recipes

- `1-click user-data` snippet per provider
- Pre-install + first-site bootstrap scripts
- Optional CLI wrapper auto-install in provisioning flow

## Quick Start

### Installation Methods

#### 1. Homebrew (macOS & Linux)
```bash
brew tap dazestack/tap
brew install dazestack-wp
```

#### 2. Debian / Ubuntu Package (`.deb`)
```bash
curl -fsSL https://github.com/DazeStack/DazeStackWP/releases/download/v0.1.3/dazestack-wp_0.1.3_all.deb -o dazestack-wp.deb
sudo apt install -y ./dazestack-wp.deb
sudo dazestack-wp
```

#### 3. Basher (Shell Package Manager)
```bash
basher install DazeStack/DazeStackWP
```

#### 4. Bpkg (Bash Package Manager)
```bash
bpkg install DazeStack/DazeStackWP
```

#### 5. Direct Download (Single Script)
```bash
curl -fsSL https://raw.githubusercontent.com/DazeStack/DazeStackWP/main/dazestack-wp.sh -o dazestack-wp.sh
chmod +x dazestack-wp.sh
sudo ./dazestack-wp.sh
```

### Fast Path

```bash
chmod +x dazestack-wp.sh
sudo bash dazestack-wp.sh
```

### Interactive Setup Flow

1. Install base stack with the command above.
2. Create your first site.
3. Point DNS to server IP.
4. Enable SSL once DNS is live.
5. Run health checks.
6. Enable CLI wrapper for easier daily commands.

```bash
sudo bash dazestack-wp.sh create-site example.com admin@example.com
sudo bash dazestack-wp.sh enable-ssl example.com
sudo bash dazestack-wp.sh health-check
sudo bash dazestack-wp.sh install-cli
```

<details>
  <summary><strong>Quick Start Option A: Run directly from GitHub</strong></summary>

```bash
curl -fsSL https://raw.githubusercontent.com/DazeStack/DazeStackWP/main/dazestack-wp.sh -o dazestack-wp.sh
chmod +x dazestack-wp.sh
sudo bash dazestack-wp.sh
```
</details>

<details>
  <summary><strong>Quick Start Option B: Cloud-init/user-data style bootstrap</strong></summary>

```bash
#!/usr/bin/env bash
set -euo pipefail
curl -fsSL https://raw.githubusercontent.com/DazeStack/DazeStackWP/main/dazestack-wp.sh -o /root/dazestack-wp.sh
chmod +x /root/dazestack-wp.sh
bash /root/dazestack-wp.sh
```
</details>

## CLI Usage

Common daily commands:

```bash
dazestack-wp list-sites
dazestack-wp create-site example.com admin@example.com
dazestack-wp health-check
dazestack-wp auto-tune
dazestack-wp help
```

## Automation-Friendly

DazeStack WP is suitable for:

- CI/CD bootstrap steps
- cloud-init and user-data workflows
- repeatable VPS provisioning scripts
- standardized team runbooks

## Command Reference (With Explanations)

### Core Lifecycle

| Command | What it does | Example |
|---|---|---|
| `dazestack-wp` | Runs main installer flow (menu on TTY). | `sudo bash dazestack-wp.sh` |
| `menu` | Opens interactive menu mode. | `sudo bash dazestack-wp.sh menu` |
| `health-check` | Runs full diagnostics across stack components. | `sudo bash dazestack-wp.sh health-check` |
| `auto-tune` | Recalculates and applies tuning presets. | `sudo bash dazestack-wp.sh auto-tune` |
| `rebalance-pools` | Recomputes PHP-FPM pool sizing for existing sites. | `sudo bash dazestack-wp.sh rebalance-pools` |
| `list-sites` | Lists all managed sites in registry. | `sudo bash dazestack-wp.sh list-sites` |

### Site Management

| Command | What it does | Example |
|---|---|---|
| `create-site` | Creates a new WordPress site, DB, pool, and core wiring. | `sudo bash dazestack-wp.sh create-site example.com admin@example.com` |
| `show-credentials` | Displays decrypted credentials for a site. | `sudo bash dazestack-wp.sh show-credentials example.com` |
| `enable-ssl` | Requests cert and enables secure vhost flow. | `sudo bash dazestack-wp.sh enable-ssl example.com` |
| `delete-site` | Removes site and related configuration (with confirmation). | `sudo bash dazestack-wp.sh delete-site example.com` |
| `upgrade-sites` | Applies new snippets/features to existing sites. | `sudo bash dazestack-wp.sh upgrade-sites` |
| `upgrade-php` | Upgrades PHP runtime (default 8.6 via Sury), FPM pools, and vhost sockets. | `sudo bash dazestack-wp.sh upgrade-php 8.6` |

### Cache, Protocol, and Compression

| Command | What it does | Example |
|---|---|---|
| `cache-status` | Shows cache hit/miss/bypass status. | `sudo bash dazestack-wp.sh cache-status --all` |
| `cache-deep-check` | Performs deeper cache behavior probes. | `sudo bash dazestack-wp.sh cache-deep-check --all` |
| `cache-purge-check` | Verifies purge module build/wiring readiness. | `sudo bash dazestack-wp.sh cache-purge-check` |
| `flush-cache` | Runs multi-tier purge (Redis, transients, PHP-FPM/OPcache, Nginx microcache). | `sudo bash dazestack-wp.sh flush-cache --all` |
| `protocol-check` | Deep protocol readiness check for HTTP/2 and HTTP/3 paths. | `sudo bash dazestack-wp.sh protocol-check --all` |
| `protocol-enforce` | Enforces protocol directives on SSL vhosts. | `sudo bash dazestack-wp.sh protocol-enforce --all` |
| `compression-status` | Reports gzip/brotli/zstd status (dynamic vs static-only). | `sudo bash dazestack-wp.sh compression-status` |
| `compression-optimize` | Applies compression preset profile. | `sudo bash dazestack-wp.sh compression-optimize auto` |
| `compression-enable-origin-brotli` | Enables dynamic Brotli on origin (direct-to-origin only). | `sudo bash dazestack-wp.sh compression-enable-origin-brotli` |
| `compression-disable-origin-brotli` | Disables dynamic Brotli (keeps `brotli_static` active; CDN-safe). | `sudo bash dazestack-wp.sh compression-disable-origin-brotli` |
| `compression-enable-origin-zstd` | Enables dynamic Zstandard on origin (direct-to-origin only). | `sudo bash dazestack-wp.sh compression-enable-origin-zstd` |
| `compression-disable-origin-zstd` | Disables dynamic Zstandard (keeps `zstd_static` active; CDN-safe). | `sudo bash dazestack-wp.sh compression-disable-origin-zstd` |

### Nginx Source Build and Edge Tooling

| Command | What it does | Example |
|---|---|---|
| `nginx-source-build` | Builds/pins Nginx from source with modern modules. | `sudo bash dazestack-wp.sh nginx-source-build stable --auto` |
| `rebuild-nginx` | Rebuilds Nginx from saved source build state. | `sudo bash dazestack-wp.sh rebuild-nginx` |
| `nginx-auto-update` | Manages scheduled source-line updates. | `sudo bash dazestack-wp.sh nginx-auto-update --status` |
| `enable-http3-all` | Patches SSL vhosts for HTTP/3 directives. | `sudo bash dazestack-wp.sh enable-http3-all` |

### CDN, Media, and Cloudflare

| Command | What it does | Example |
|---|---|---|
| `cdn-enable` | Enables CDN rewrite route for a site. | `sudo bash dazestack-wp.sh cdn-enable example.com https://cdn.example.com custom` |
| `cdn-disable` | Disables CDN rewrite route. | `sudo bash dazestack-wp.sh cdn-disable example.com` |
| `cdn-status` | Shows CDN status for site. | `sudo bash dazestack-wp.sh cdn-status example.com` |
| `update-cloudflare-ips` | Refreshes Cloudflare IP mappings. | `sudo bash dazestack-wp.sh update-cloudflare-ips` |
| `optimize-images` | Generates AVIF/WebP variants in parallel (enabled by default + nightly cron). | `sudo bash dazestack-wp.sh optimize-images --all` |

### Bulk Ingestion and WP-CLI Operations

| Command | What it does | Example |
|---|---|---|
| `wp-bulk-start` | Suppresses archive purge floods during batch jobs. | `sudo bash dazestack-wp.sh wp-bulk-start example.com` |
| `wp-bulk-finish` | Restores standard purge options and flushes cache once. | `sudo bash dazestack-wp.sh wp-bulk-finish example.com` |
| `wp-bulk-run` | Wraps any WP-CLI command with automated purge suppression. | `sudo bash dazestack-wp.sh wp-bulk-run example.com post generate --count=500` |

For full command list, run:

```bash
sudo bash dazestack-wp.sh help
```

## Backups and Maintenance

- Encrypted scheduled database backups
- Backup cleanup by age (`remove-old-backups`)
- Health and tuning maintenance commands
- Controlled reset/reinstall flows for lifecycle management

Always test restore procedures in staging.

## Architecture Snapshot

```mermaid
flowchart LR
    U[Visitor] --> N[Nginx\nTLS, HTTP/2, optional HTTP/3, microcache]
    N --> P[Per-site PHP-FPM Pool]
    P --> W[WordPress Site]
    W --> M[(MariaDB)]
    W --> R[(Redis DB per site)]
    B[Backup + Rotation Jobs] --> E[Encrypted Backup Artifacts]
    T[Health + Auto-Tune] --> N
    T --> P
    T --> M
```

## Important Paths

- State and registries: `/var/lib/dazestack-wp/`
- Logs: `/var/log/dazestack-wp/` and `/var/www/<domain>/logs/`
- Backups: `/var/backups/dazestack-wp/`
- Credentials: `/root/.dazestack-wp/`
- Cloudflare recommendations: `/etc/dazestack-wp/cloudflare-recommended.txt`
- Nginx catch-all & cache zones: `/etc/nginx/sites-available/00-default-catchall.conf`, `/etc/nginx/conf.d/00-rate-limits.conf`, `/etc/nginx/conf.d/10-cache-zones.conf`, `/etc/tmpfiles.d/nginx-cache.conf`
- Fail2ban multi-site config: `/etc/fail2ban/jail.local`

## Documentation

- Quick Start: `QUICK-START-GUIDE.md`
- FAQ: `FAQ.md`
- Security: `SECURITY.md`
- Contributing: `CONTRIBUTING.md`
- Current Audit: `dazestack-wp-audit.md`
- Changelog: `CHANGELOG.md`
- License: `LICENSE`
- AGPLv3 Full Text: `LICENSES/AGPL-3.0.txt`
- Commercial Terms: `COMMERCIAL_LICENSE.md`
- Trademark Usage: `TRADEMARK.md`

## Interactive Menu Experience

`dazestack-wp.sh menu` launches a full interactive operations console with 28 actions.

```text
MENU GROUPS
- Installation & Site Ops: 1-7, 20, 25
- Performance & Tuning: 8-9, 14, 22-24, 26-28
- Maintenance & Cleanup: 11-13, 15-16
- CDN/Cloud/Media: 10, 17-19
- Nginx Source Build (advanced): 21 (with nested submenu)
```

### Main Menu Highlights

| Menu Option | Action |
|---|---|
| `1` | Full installation |
| `2` | Create WordPress site |
| `6` | Enable SSL for site |
| `7` | Health check |
| `8` | Auto-tune performance |
| `9` | Rebalance PHP-FPM pools |
| `14` | Compression status |
| `18` | Flush Redis object cache (all sites) |
| `20` | Upgrade existing sites |
| `21` | Nginx source build submenu |
| `22` | Cache status report (HIT/MISS/BYPASS) |
| `23` | Deep cache diagnostics |
| `24` | Optimize compression profile |
| `25` | Upgrade PHP runtime (`8.6` / `8.5`) |
| `26` | Flush all caches (WP + Redis + Nginx + OPcache) |
| `27` | Cache purge module readiness check |
| `28` | Bulk WP-CLI ingestion mode (pause/resume purges) |

### Advanced Nginx Submenu

- Build Nginx from source (with prompts for HTTP/3, Brotli, Zstd)
- Rebuild source-built Nginx
- Show build state
- Enforce HTTP/2 + HTTP/3 across SSL vhosts
- Manage Nginx auto-update schedule

## Module Sections (From the Codebase)

The installer is modular by design and split into core sections plus executable phases.

### Core Script Sections

| Section | Responsibility |
|---|---|
| `SECTION 1` | Core configuration/constants and defaults |
| `SECTION 2` | Security helper functions |
| `SECTION 3` | Input validation and sanitization |
| `SECTION 4` | Encryption and credential management |
| `SECTION 5` | Atomic locking for shared state safety |
| `SECTION 6` | Rollback and error recovery |
| `SECTION 7` | Registry/state functions (domains, Redis DB allocator) |
| `SECTION 8` | Resource calculator and adaptive sizing |
| `SECTION 9` | MySQL socket detection |
| `SECTION 10` | Pre-flight validation |
| `SECTION 11` | Installation phases (modular phase runner) |
| `SECTION 12` | Site management operations |
| `SECTION 13` | CLI entry point and command dispatch/menu flow |

### Installation Phases (`list-phases`)

`system-prerequisites` • `php` • `certbot` • `nginx` • `mariadb` • `redis` • `php-pools` • `registries` • `idempotency` • `microcache` • `cron` • `logrotate` • `backups` • `security` • `cleanup` • `health-check`

## Project Layout

```text
.
├── dazestack-wp.sh
├── AGENTS.md
├── INDEX.md
├── README.md
├── QUICK-START-GUIDE.md
├── FAQ.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── dazestack-wp-audit.md
├── tests/
├── debian/
├── Formula/
├── .graphifyignore
├── .agents/
├── LICENSE
├── LICENSES/
│   └── AGPL-3.0.txt
├── COMMERCIAL_LICENSE.md
└── TRADEMARK.md
```

## Licensing (Open-Core)

DazeStack WP uses a dual-license open-core model:

- Open Source: AGPLv3 (`LICENSE`)
- Canonical AGPL text: `LICENSES/AGPL-3.0.txt`
- Commercial License: available for proprietary/closed distribution and hosted-commercial terms (`COMMERCIAL_LICENSE.md`)

## Trademark

"DazeStack" and related branding assets are project trademarks.
Use of names/logos in derivatives or commercial offerings must follow `TRADEMARK.md`.

<p align="center">
  <img alt="DazeStack Badge" src="https://img.shields.io/badge/DazeStack-Brand%20Protected-0b3b2e?style=for-the-badge">
  <img alt="Ash Digital Services Badge" src="https://img.shields.io/badge/Ash%20Digital%20Services-Official%20Brand-1f2937?style=for-the-badge">
</p>

## Contributing

Contributions are welcome across docs, performance tuning, quality, and operational hardening.
For workflow and validation expectations, see `CONTRIBUTING.md`.

## Support and Contact

- DazeStack: https://dazestack.com
- Founder: https://ashishdungdung.com
- Email: hello@dazestack.com

## Credits

<p align="center">
  <img alt="Built by" src="https://img.shields.io/badge/Built%20by-Ashish%20Dungdung-0f172a?style=for-the-badge">
  <img alt="DazeStack" src="https://img.shields.io/badge/DazeStack-Ecosystem-0b3b2e?style=for-the-badge">
</p>

<p align="center">
  <strong>Built by <a href="https://ashishdungdung.com">Ashish Dungdung</a> under the <a href="https://dazestack.com">DazeStack</a> ecosystem.</strong><br>
  Ash Digital Services: <a href="https://ashishdungdung.com">ashishdungdung.com</a> | DazeStack: <a href="https://dazestack.com">dazestack.com</a><br>
  If this project saves you time, please star the repository and share feedback via issues/discussions.
</p>


