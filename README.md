# AuraGuardian – WordPress Plugin v1.1.1

> **Note on Features & Quotas**: Advanced features (like Bot Challenge and Custom Shield Pages) are tied to your subscription plan. If you exceed your monthly API quota, the agent will operate in a degraded mode (basic protection) before ultimately failing-open to prevent locking you out of your own site. All configuration rules are centrally managed via the dashboard.

## Overview

The AuraGuardian WordPress plugin integrates a full in-process WAF into any WordPress/WooCommerce site. It runs as a `mu-plugin` or standard plugin, intercepting every request before WordPress initializes.

## Risk-Scoring Engine

Every request is evaluated by an **additive 0–100 risk-scoring engine**. Signals are scored independently and summed:

| Signal            | Points | Rationale                          |
|-------------------|--------|------------------------------------|
| Empty/missing UA  | +40    | No legitimate browser omits UA     |
| Headless UA hint  | +25    | Puppeteer, PhantomJS, Playwright   |
| Missing Accept-*  | +15    | Real browsers always send Accept   |
| POST without Referer | +20 | Form spam / API abuse pattern      |
| Rate burst (>24/sec)| +35  | Automated scanning / DDoS          |

## 5-Tier Graduated Response

| Tier        | Score Range | Action                                    |
|-------------|-------------|-------------------------------------------|
| **ALLOW**   | 0 – 39      | Request proceeds normally                 |
| **SLOW**    | 40 – 59     | 2-second `sleep()` delay                  |
| **CHALLENGE** | 60 – 74   | JavaScript challenge page                 |
| **DECOY**   | 75 – 84     | Serve fake/scrambled content              |
| **BLOCK**   | 85 – 100    | Hard block (403 / `wp_die()`)             |

## Installation

### Method 1: Dashboard (Recommended)

1. Go to **Console → Deployment → WordPress**
2. Download the `.zip` plugin bundle
3. In WordPress admin: **Plugins → Add New → Upload Plugin**
4. Activate and enter your license key under **Settings → AuraGuardian**

### Method 2: MU-Plugin (Earliest Boot)

Copy `ultimateprotector.php` to `wp-content/mu-plugins/`:

```php
// wp-content/mu-plugins/ultimateprotector-loader.php
require_once __DIR__ . '/ultimateprotector/ultimateprotector.php';
```

### Method 3: wp-config.php

```php
// wp-config.php (before "That's all, stop editing!")
define('UP_LICENSE_KEY', 'UP_LIVE_xxxxx');
require_once ABSPATH . 'wp-content/plugins/ultimateprotector/ultimateprotector.php';
```

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `UP_LICENSE_KEY` | — | License key from AuraGuardian console |
| `UP_API_URL` | `https://auraguardian.co/api` | API endpoint |
| `UP_MODE` | `enforce` | `observe` (log only) or `enforce` |
| `UP_LOG_ALLOWED` | `false` | Log ALLOW-tier requests |
| `UP_RATE_TOKENS` | `8` | Token-bucket refill rate (tokens/sec) |
| `UP_RATE_BURST` | `24` | Maximum burst capacity |

## Token-Bucket Rate Limiting

The plugin uses a **path-aware token-bucket** rate limiter (8 tokens/sec, 24 burst). Each unique IP+path pair gets its own bucket. Exceeding the burst triggers a +35 risk score contribution.

## SEO Safety

When enabled in the dashboard, verified Googlebot and Bingbot crawlers bypass the challenge/block tiers to ensure indexing is not disrupted.

## Fail-Open Guarantee

If the AuraGuardian API is unreachable, the plugin silently passes all traffic. Your site is never blocked due to connectivity issues.

## Uninstallation

Deactivate and delete via **Plugins → Installed Plugins**. No database tables are created; all telemetry is stored server-side.
