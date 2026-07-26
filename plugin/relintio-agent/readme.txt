=== Relintio Agent ===
Contributors: Relintio
Tags: security, WAF, protection, firewall, anti-bot
Requires at least: 5.0
Tested up to: 7.0
Stable tag: 1.1.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Relintio cloud security agent for WordPress.

== Description ==

The Relintio WordPress plugin integrates a full in-process WAF into any WordPress/WooCommerce site. It runs as a `mu-plugin` or standard plugin, intercepting every request before WordPress initializes.

== Risk-Scoring Engine ==

Every request is evaluated by an additive 0-100 risk-scoring engine. Signals are scored independently and summed:

* Empty/missing User-Agent: +40
* Headless User-Agent hint (Puppeteer, Playwright): +25
* Missing Accept-* headers: +15
* POST request without Referer: +20
* Rate burst (>24/sec): +35

== Installation ==

1. Upload the plugin files to the `/wp-content/plugins/relintio-agent` directory, or install the plugin through the WordPress plugins screen directly.
2. Activate the plugin through the 'Plugins' screen in WordPress.
3. Enter your license key under Settings -> Relintio.

== Uninstallation ==

Deactivate and delete via Plugins -> Installed Plugins. No database tables are created; all telemetry is stored server-side.

== Changelog ==

= 1.1.5 =
* Self-hosted auto-updates: the plugin now checks the platform for new versions, shows them on the Plugins screen like any other plugin, and installs them automatically. Distribution is self-hosted (Dashboard -> Deployment), not through WordPress.org.

= 1.1.4 =
* Maintenance release.
