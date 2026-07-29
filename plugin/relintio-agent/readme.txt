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

Every request is evaluated by an additive risk-scoring engine, clamped to 0-100. Signals are scored independently and summed. The name in brackets is the reason code the event log records:

* Token-bucket rate limit exceeded — 8 requests/second refilled into a 24-request burst, scaled per route (`rate_burst`): +35
* Empty User-Agent (`ua_empty`): +50
* User-Agent shorter than 10 characters (`ua_too_short`): +25
* No Accept-Language header (`no_accept_language`): +20
* No Accept header, or a bare wildcard one (`generic_accept`): +15
* Connection: close, an HTTP/1.0 client signal (`conn_close`): +10
* POST with no Referer (`post_no_referer`): +15
* A configured scanner keyword appears in the User-Agent (`scanner_keyword`): +15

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
