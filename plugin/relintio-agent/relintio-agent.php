<?php
/*
 * Plugin Name: Relintio Agent
 * Description: Relintio cloud security agent for WordPress.
 * Version: 1.1.5
 * Author: Relintio
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */

if (! defined('ABSPATH')) {
    exit;
}

define('UP_WP_PLUGIN_VERSION', '1.1.5');
define('UP_PLATFORM_API_URL', '{{API_URL}}');
define('UP_DEFAULT_LICENSE_KEY', '{{LICENSE_KEY}}');

// Private auto-updates (platform-hosted).
define('UP_UPDATE_API_BASE', rtrim(UP_PLATFORM_API_URL, '/'));

const UP_OPT_ENABLED = 'up_enabled';
const UP_OPT_LICENSE_KEY = 'up_license_key';
const UP_OPT_ONLY_PATHS = 'up_only_paths';
const UP_OPT_EXCEPT_PATHS = 'up_except_paths';
const UP_OPT_PROTECT_LOGIN = 'up_protect_login';
const UP_WP_SLUG = 'relintio-agent';
const UP_UPDATE_CACHE_KEY = 'up_update_check_cache';
const UP_UPDATE_CACHE_TTL = 6 * HOUR_IN_SECONDS;

function up_normalize_lines_to_patterns(string $raw): array
{
    $lines = preg_split('/\R+/', $raw) ?: [];
    $out = [];
    foreach ($lines as $line) {
        $p = trim((string) $line);
        if ($p === '') {
            continue;
        }
        $out[] = $p;
    }

    return array_values(array_unique($out));
}

function up_default_except_paths(): array
{
    return [
        '/wp-admin/*',
        '/wp-login.php',
        '/wp-json/*',
        '/xmlrpc.php',
        '/wp-cron.php',
    ];
}

function up_activate(): void
{
    if (get_option(UP_OPT_ENABLED, null) === null) {
        add_option(UP_OPT_ENABLED, 1);
    }

    if (get_option(UP_OPT_LICENSE_KEY, '') === '') {
        add_option(UP_OPT_LICENSE_KEY, UP_DEFAULT_LICENSE_KEY);
    }

    if (get_option(UP_OPT_EXCEPT_PATHS, '') === '') {
        add_option(UP_OPT_EXCEPT_PATHS, implode("\n", up_default_except_paths()));
    }

    if (get_option(UP_OPT_PROTECT_LOGIN, null) === null) {
        add_option(UP_OPT_PROTECT_LOGIN, 0);
    }
}

register_activation_hook(__FILE__, 'up_activate');

function up_admin_menu(): void
{
    // Top-level menu so it isn't hidden under Settings.
    add_menu_page(
        'Relintio',
        'Relintio',
        'manage_options',
        'relintio-agent',
        'up_render_settings_page',
        up_admin_menu_icon(),
        56
    );

    // Ensure there is always a visible “Settings” submenu too.
    add_submenu_page(
        'relintio-agent',
        'Settings',
        'Settings',
        'manage_options',
        'relintio-agent',
        'up_render_settings_page'
    );

    add_submenu_page(
        'relintio-agent',
        'Diagnostics',
        'Diagnostics',
        'manage_options',
        'relintio-agent-diagnostics',
        'up_render_diagnostics_page'
    );
}

add_action('admin_menu', 'up_admin_menu');

/**
 * Signing headers for a call this wrapper makes on its own.
 *
 * The agent inside `includes/agent.php` signs everything it sends, but the
 * plugin wrapper makes three calls of its own — the connection test, the
 * heartbeat and the cache purge — and none of them went through it. Under
 * `agent_signature_mode=required` all three take a 401: the heartbeat is
 * non-blocking so nobody sees it and the site silently reads as offline, and
 * the Purge Agent Cache button stops bumping rules_version while still
 * reporting success locally.
 *
 * Duplicated here rather than reached into the agent class, because the
 * wrapper runs in contexts — the admin screens, an AJAX handler — where the
 * agent has not been booted and its static licence key is unset.
 *
 * @param  string  $json  The exact body that will be transmitted.
 * @return array<string,string>
 */
function up_signing_headers(string $json, string $licenseKey): array
{
    $timestamp = time();
    $nonce = rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
    $base = 'v1:'.$timestamp.':'.$nonce.':'.hash('sha256', $json);

    return [
        'X-Relintio-Timestamp' => (string) $timestamp,
        'X-Relintio-Nonce' => $nonce,
        'X-Relintio-Signature' => 'v1='.hash_hmac('sha256', $base, $licenseKey),
    ];
}

function up_render_diagnostics_page(): void
{
    if (! current_user_can('manage_options')) {
        return;
    }

    $apiUrl = UP_PLATFORM_API_URL;
    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    $enabled = (int) get_option(UP_OPT_ENABLED, 1);
    $domain = wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown';
    $except = up_normalize_lines_to_patterns((string) get_option(UP_OPT_EXCEPT_PATHS, ''));
    if ($except === []) {
        $except = up_default_except_paths();
    }

    echo '<div class="wrap"><h1>Relintio — Diagnostics</h1>';
    echo '<table class="widefat" style="max-width:720px">';
    echo '<tbody>';

    // 1. Config
    echo '<tr><td><strong>API URL</strong></td><td>'.esc_html($apiUrl).'</td></tr>';
    echo '<tr><td><strong>License Key</strong></td><td>'.esc_html(substr($licenseKey, 0, 8).'…').' ('.strlen($licenseKey).' chars)</td></tr>';
    echo '<tr><td><strong>Enabled</strong></td><td>'.($enabled === 1 ? '✅ Yes' : '❌ No').'</td></tr>';
    echo '<tr><td><strong>Domain</strong></td><td>'.esc_html($domain).'</td></tr>';
    echo '<tr><td><strong>Except Paths</strong></td><td><code>'.esc_html(implode('</code>, <code>', $except)).'</code></td></tr>';

    // 2. Transport
    $hasWpRemote = function_exists('wp_remote_post');
    $hasCurl = function_exists('curl_init');
    $hasFileGetContents = (bool) ini_get('allow_url_fopen');
    echo '<tr><td><strong>wp_remote_post</strong></td><td>'.($hasWpRemote ? '✅' : '❌').'</td></tr>';
    echo '<tr><td><strong>cURL</strong></td><td>'.($hasCurl ? '✅' : '❌').'</td></tr>';
    echo '<tr><td><strong>allow_url_fopen</strong></td><td>'.($hasFileGetContents ? '✅' : '❌').'</td></tr>';
    echo '<tr><td><strong>openssl</strong></td><td>'.(function_exists('openssl_decrypt') ? '✅' : '❌').'</td></tr>';

    // 3. Agent file check
    $agentPath = __DIR__.'/includes/agent.php';
    echo '<tr><td><strong>agent.php exists</strong></td><td>'.(file_exists($agentPath) ? '✅' : '❌ MISSING').'</td></tr>';
    if (file_exists($agentPath)) {
        $agentSrc = file_get_contents($agentPath);
        $hasPlaceholder = is_string($agentSrc) && str_contains($agentSrc, '{{API_URL}}');
        echo '<tr><td><strong>agent.php placeholders</strong></td><td>'.($hasPlaceholder ? '⚠️ {{API_URL}} NOT replaced — download ZIP from dashboard' : '✅ Replaced').'</td></tr>';
    }

    // 4. API connectivity test
    echo '</tbody></table>';
    echo '<h2 style="margin-top:20px">API Connectivity Test</h2>';
    echo '<table class="widefat" style="max-width:720px"><tbody>';

    $verifyUrl = rtrim($apiUrl, '/').'/agent/verify';
    echo '<tr><td><strong>Verify URL</strong></td><td>'.esc_html($verifyUrl).'</td></tr>';

    $testPayload = json_encode([
        'license_key' => $licenseKey,
        'domain' => $domain,
        'agent_version' => UP_WP_PLUGIN_VERSION,
        'agent_kind' => 'wordpress',
    ]);

    $testSigning = up_signing_headers($testPayload, $licenseKey);

    $res = wp_remote_post($verifyUrl, [
        'timeout' => 10,
        'sslverify' => true,
        'headers' => array_merge([
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ], $testSigning),
        'body' => $testPayload,
    ]);

    if (is_wp_error($res)) {
        echo '<tr><td><strong>Result</strong></td><td style="color:red">❌ WP_Error: '.esc_html($res->get_error_message()).'</td></tr>';

        // Retry without SSL verification
        // A fresh nonce: the first attempt may have reached the server and
        // burned the old one, and a replayed nonce fails for a reason that
        // looks nothing like the SSL problem this retry is diagnosing.
        $res2 = wp_remote_post($verifyUrl, [
            'timeout' => 10,
            'sslverify' => false,
            'headers' => array_merge(
                ['Content-Type' => 'application/json', 'Accept' => 'application/json'],
                up_signing_headers($testPayload, $licenseKey)
            ),
            'body' => $testPayload,
        ]);
        if (is_wp_error($res2)) {
            echo '<tr><td><strong>Retry (no SSL verify)</strong></td><td style="color:red">❌ '.esc_html($res2->get_error_message()).'</td></tr>';
        } else {
            $code2 = wp_remote_retrieve_response_code($res2);
            echo '<tr><td><strong>Retry (no SSL verify)</strong></td><td style="color:orange">⚠️ HTTP '.intval($code2).' — SSL certificate issue on this server</td></tr>';
        }
    } else {
        $code = wp_remote_retrieve_response_code($res);
        $body = wp_remote_retrieve_body($res);
        echo '<tr><td><strong>HTTP Status</strong></td><td>'.($code >= 200 && $code < 300 ? '✅ ' : '❌ ').intval($code).'</td></tr>';

        $json = @json_decode((string) $body, true);
        if (is_array($json)) {
            echo '<tr><td><strong>Response status</strong></td><td>'.esc_html($json['status'] ?? 'N/A').'</td></tr>';
            echo '<tr><td><strong>Encrypted payload</strong></td><td>'.(! empty($json['payload']) ? '✅ Present ('.strlen($json['payload']).' bytes)' : '❌ Missing').'</td></tr>';
            echo '<tr><td><strong>Server intel version</strong></td><td>'.esc_html($json['intel_version'] ?? 'N/A').'</td></tr>';

            // Try decrypt
            if (! empty($json['payload']) && ! empty($json['encrypted'])) {
                $decoded = base64_decode($json['payload']);
                if ($decoded !== false && strlen($decoded) >= 49) {
                    $iv = substr($decoded, 0, 16);
                    $hmac = substr($decoded, -32);
                    $cipher = substr($decoded, 16, -32);
                    $encKey = hash('sha256', $licenseKey, true);
                    $macKey = hash('sha256', $licenseKey.':hmac', true);
                    $expectedHmac = hash_hmac('sha256', $iv.$cipher, $macKey, true);

                    if (hash_equals($expectedHmac, $hmac)) {
                        $plain = @openssl_decrypt($cipher, 'aes-256-cbc', $encKey, OPENSSL_RAW_DATA, $iv);
                        if ($plain !== false) {
                            $rules = @json_decode($plain, true);
                            if (is_array($rules)) {
                                echo '<tr><td><strong>Decrypt</strong></td><td style="color:green">✅ Success</td></tr>';
                                echo '<tr><td><strong>Rule keys</strong></td><td><code>'.esc_html(implode('</code>, <code>', array_keys($rules))).'</code></td></tr>';
                                $geoCount = is_array($rules['block_geo'] ?? null) ? count($rules['block_geo']) : 0;
                                $uaCount = is_array($rules['scanner_uas'] ?? null) ? count($rules['scanner_uas']) : 0;
                                $ispCount = is_array($rules['banned_isps'] ?? null) ? count($rules['banned_isps']) : 0;
                                echo '<tr><td><strong>Blocked geos</strong></td><td>'.$geoCount.'</td></tr>';
                                echo '<tr><td><strong>Scanner UAs</strong></td><td>'.$uaCount.'</td></tr>';
                                echo '<tr><td><strong>Banned ISPs</strong></td><td>'.$ispCount.'</td></tr>';
                            } else {
                                echo '<tr><td><strong>Decrypt</strong></td><td style="color:red">❌ Decrypted but not valid JSON</td></tr>';
                            }
                        } else {
                            echo '<tr><td><strong>Decrypt</strong></td><td style="color:red">❌ openssl_decrypt failed</td></tr>';
                        }
                    } else {
                        echo '<tr><td><strong>Decrypt</strong></td><td style="color:red">❌ HMAC mismatch — license key may differ</td></tr>';
                    }
                } else {
                    echo '<tr><td><strong>Decrypt</strong></td><td style="color:red">❌ Payload too short or base64 failed</td></tr>';
                }
            }
        } else {
            echo '<tr><td><strong>Response body</strong></td><td style="color:red">❌ Not valid JSON: '.esc_html(substr((string) $body, 0, 200)).'</td></tr>';
        }
    }

    // 5. Cache status
    $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio';
    $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.md5($licenseKey.$domain).'.dat';
    echo '</tbody></table>';
    echo '<h2 style="margin-top:20px">Cache Status</h2>';
    echo '<table class="widefat" style="max-width:720px"><tbody>';
    echo '<tr><td><strong>Cache dir</strong></td><td>'.esc_html($cacheDir).'</td></tr>';
    echo '<tr><td><strong>Cache file</strong></td><td>'.esc_html($cacheFile).'</td></tr>';
    echo '<tr><td><strong>Cache exists</strong></td><td>'.(file_exists($cacheFile) ? '✅ Yes (age: '.(time() - filemtime($cacheFile)).'s)' : '❌ No').'</td></tr>';
    if (file_exists($cacheFile)) {
        $cached = @file_get_contents($cacheFile);
        $cacheData = is_string($cached) ? @json_decode($cached, true) : null;
        if (is_array($cacheData)) {
            echo '<tr><td><strong>Cached rule keys</strong></td><td><code>'.esc_html(implode('</code>, <code>', array_keys($cacheData))).'</code></td></tr>';
        } else {
            echo '<tr><td><strong>Cache content</strong></td><td style="color:red">❌ Invalid</td></tr>';
        }
    }
    echo '<tr><td><strong>Cache dir writable</strong></td><td>'.(is_dir($cacheDir) && is_writable($cacheDir) ? '✅' : (is_writable(sys_get_temp_dir()) ? '⚠️ Dir not created yet' : '❌ Not writable')).'</td></tr>';
    echo '</tbody></table>';

    echo '</div>';
}

function up_admin_menu_icon(): string
{
    $iconPath = plugin_dir_path(__FILE__).'assets/relintio-wp.svg';
    if (is_readable($iconPath)) {
        $svg = file_get_contents($iconPath);
        if (is_string($svg) && $svg !== '') {
            // Data URL avoids any server MIME-type / SVG upload restrictions.
            return 'data:image/svg+xml;base64,'.base64_encode($svg);
        }
    }

    return 'dashicons-shield';
}

function up_plugin_action_links(array $links): array
{
    $settingsUrl = admin_url('admin.php?page=relintio-agent');
    array_unshift($links, '<a href="'.esc_url($settingsUrl).'">'.esc_html__('Settings').'</a>');

    return $links;
}

add_filter('plugin_action_links_'.plugin_basename(__FILE__), 'up_plugin_action_links');

function up_register_settings(): void
{
    register_setting('relintio-agent', UP_OPT_ENABLED, ['type' => 'integer', 'sanitize_callback' => 'absint']);
    register_setting('relintio-agent', UP_OPT_PROTECT_LOGIN, ['type' => 'integer', 'sanitize_callback' => 'absint']);
    register_setting('relintio-agent', UP_OPT_LICENSE_KEY, ['type' => 'string', 'sanitize_callback' => 'sanitize_text_field']);
    register_setting('relintio-agent', UP_OPT_ONLY_PATHS, ['type' => 'string', 'sanitize_callback' => 'sanitize_textarea_field']);
    register_setting('relintio-agent', UP_OPT_EXCEPT_PATHS, ['type' => 'string', 'sanitize_callback' => 'sanitize_textarea_field']);
}

add_action('admin_init', 'up_register_settings');

function up_platform_web_url(string $apiUrl): string
{
    $parts = wp_parse_url($apiUrl);
    if (! is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return rtrim($apiUrl, '/');
    }

    $host = preg_replace('/^api\./i', '', (string) $parts['host']) ?: (string) $parts['host'];
    $port = isset($parts['port']) ? ':'.(int) $parts['port'] : '';

    return strtolower((string) $parts['scheme']).'://'.$host.$port;
}

function up_render_settings_page(): void
{
    if (! current_user_can('manage_options')) {
        return;
    }

    $enabled = (int) get_option(UP_OPT_ENABLED, 1);
    $protectLogin = (int) get_option(UP_OPT_PROTECT_LOGIN, 0);
    $licenseKey = (string) get_option(UP_OPT_LICENSE_KEY, '');
    $onlyPaths = (string) get_option(UP_OPT_ONLY_PATHS, '');
    $exceptPaths = (string) get_option(UP_OPT_EXCEPT_PATHS, implode("\n", up_default_except_paths()));

    $apiUrl = rtrim((string) UP_PLATFORM_API_URL, '/');
    $dashboardUrl = up_platform_web_url($apiUrl);
    $docsUrl = rtrim($dashboardUrl, '/').'/docs/wordpress';
    $supportUrl = rtrim($dashboardUrl, '/').'/contact';

    $statusLabel = $enabled === 1 ? 'Active' : 'Disabled';
    $statusColor = $enabled === 1 ? '#00a32a' : '#d63638';
    $keyMasked = $licenseKey !== '' ? substr($licenseKey, 0, 8).'••••••••' : '—';

    // Read cached rules for security overview
    $domain = wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown';
    $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio';
    $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.md5($licenseKey.$domain).'.dat';
    $cacheExists = file_exists($cacheFile);
    $cacheAge = $cacheExists ? (time() - filemtime($cacheFile)) : 0;
    $cachedRules = null;
    if ($cacheExists) {
        $raw = @file_get_contents($cacheFile);
        if (is_string($raw)) {
            $cachedRules = @json_decode($raw, true);
        }
    }

    $geoCount = is_array($cachedRules['block_geo'] ?? null) ? count($cachedRules['block_geo']) : 0;
    $ispCount = is_array($cachedRules['banned_isps'] ?? null) ? count($cachedRules['banned_isps']) : 0;
    $uaCount = is_array($cachedRules['scanner_uas'] ?? null) ? count($cachedRules['scanner_uas']) : 0;
    $sensitivity = $cachedRules['sensitivity'] ?? '—';
    $challengeOn = ! empty($cachedRules['challenge_enabled']);
    $vpnShield = ! empty($cachedRules['block_vpn']);
    $seoSafety = ! empty($cachedRules['seo_safety_enabled']);
    $geoMode = $cachedRules['geo_mode'] ?? 'blacklist';
    $obsidianOn = ! empty($cachedRules['obsidian_active']);

    $except = up_normalize_lines_to_patterns($exceptPaths);
    $only = up_normalize_lines_to_patterns($onlyPaths);

    ?>
    <div class="wrap" id="up-admin">

        <style>
            #up-admin { max-width: 920px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
            .up-header { display: flex; align-items: center; gap: 14px; margin-bottom: 24px; }
            .up-header img { height: 36px; width: auto; }
            .up-header h1 { font-size: 22px; font-weight: 700; margin: 0; }
            .up-header .up-ver { color: #999; font-size: 12px; font-weight: 400; margin-left: 6px; }

            /* Tabs */
            .up-tabs { display: flex; gap: 0; border-bottom: 2px solid #e0e0e0; margin-bottom: 0; }
            .up-tab { padding: 12px 20px; font-size: 13px; font-weight: 600; color: #666; cursor: pointer; border: none; background: none; border-bottom: 2px solid transparent; margin-bottom: -2px; transition: all 0.2s; }
            .up-tab:hover { color: #333; }
            .up-tab.active { color: #1d2327; border-bottom-color: #c49b17; }

            /* Panels */
            .up-panel { display: none; padding: 24px 0; }
            .up-panel.active { display: block; }

            /* Cards */
            .up-card { background: #fff; border: 1px solid #e0e0e0; border-radius: 10px; padding: 20px; margin-bottom: 16px; }
            .up-card h3 { margin: 0 0 12px; font-size: 14px; font-weight: 700; color: #1d2327; display: flex; align-items: center; gap: 8px; }
            .up-card h3 .up-card-icon { font-size: 16px; }

            /* Status grid */
            .up-status-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
            .up-stat { background: #f9f9f9; border-radius: 8px; padding: 14px 16px; border: 1px solid #f0f0f0; }
            .up-stat-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #999; margin-bottom: 5px; }
            .up-stat-value { font-size: 17px; font-weight: 700; color: #1d2327; }
            .up-stat-value code { font-size: 12px; font-weight: 600; background: #f0f0f0; padding: 2px 8px; border-radius: 4px; }
            .up-stat-value .up-stat-sub { font-size: 11px; font-weight: 500; color: #999; margin-left: 4px; }

            /* Status badge */
            .up-badge { display: inline-flex; align-items: center; gap: 6px; padding: 4px 12px; border-radius: 99px; font-size: 12px; font-weight: 700; }
            .up-badge-dot { width: 8px; height: 8px; border-radius: 99px; }

            /* Quick links */
            .up-links { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
            .up-links a { display: inline-flex; align-items: center; gap: 5px; padding: 7px 16px; border-radius: 6px; font-size: 12px; font-weight: 600; text-decoration: none; border: 1px solid #ddd; color: #555; transition: all 0.2s; }
            .up-links a:hover { border-color: #c49b17; color: #c49b17; background: #fffdf5; }

            /* Form elements */
            .up-field { margin-bottom: 20px; }
            .up-field label { display: block; font-size: 13px; font-weight: 600; color: #1d2327; margin-bottom: 6px; }
            .up-field .description { font-size: 12px; color: #999; margin-top: 4px; }
            .up-toggle { display: flex; align-items: center; gap: 10px; }
            .up-toggle input[type="checkbox"] { width: 18px; height: 18px; }

            /* Buttons */
            .up-conn-btn { background: #c49b17; color: #fff; border: none; padding: 8px 18px; border-radius: 6px; font-size: 12px; font-weight: 700; cursor: pointer; transition: 0.2s; }
            .up-conn-btn:hover { background: #a88314; }
            .up-conn-result { margin-top: 8px; font-size: 12px; font-weight: 600; }

            /* Security overview */
            .up-sec-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 16px; }
            .up-sec-item { background: #f9f9f9; border-radius: 8px; padding: 14px 16px; border: 1px solid #f0f0f0; display: flex; align-items: flex-start; gap: 10px; }
            .up-sec-icon { font-size: 22px; line-height: 1; flex-shrink: 0; }
            .up-sec-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #999; margin-bottom: 2px; }
            .up-sec-val { font-size: 14px; font-weight: 700; color: #1d2327; }
            .up-sec-active { color: #00a32a; }
            .up-sec-off { color: #d63638; }
            .up-sec-na { color: #999; }

            /* Rule chips */
            .up-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px; }
            .up-chip { display: inline-block; padding: 3px 10px; border-radius: 99px; font-size: 10px; font-weight: 700; border: 1px solid #e0e0e0; color: #555; background: #fff; }
            .up-chip-warn { border-color: #d63638; color: #d63638; background: #fce8e6; }
            .up-chip-ok { border-color: #00a32a; color: #00a32a; background: #e6f4ea; }
            .up-chip-info { border-color: #2271b1; color: #2271b1; background: #e8f0fe; }

            /* Sync banner */
            .up-sync-banner { display: flex; align-items: center; gap: 10px; padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; font-size: 12px; font-weight: 600; }
            .up-sync-ok { background: #e6f4ea; color: #00a32a; border: 1px solid #b7dfbf; }
            .up-sync-stale { background: #fcf0c5; color: #8a6d00; border: 1px solid #e0c860; }
            .up-sync-empty { background: #fce8e6; color: #d63638; border: 1px solid #f1b1ad; }

            /* Help cards */
            .up-help-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
            @media (max-width: 600px) { .up-help-grid { grid-template-columns: 1fr; } }
            .up-help-card { background: #f9f9f9; border-radius: 8px; padding: 20px; text-align: center; border: 1px solid #f0f0f0; transition: border-color 0.2s; }
            .up-help-card:hover { border-color: #c49b17; }
            .up-help-card h4 { font-size: 14px; font-weight: 700; margin: 8px 0 4px; }
            .up-help-card p { font-size: 12px; color: #888; margin: 0 0 12px; }
            .up-help-card a { font-size: 12px; font-weight: 700; color: #c49b17; text-decoration: none; }

            /* Health checks */
            .up-health-table { width: 100%; border-collapse: collapse; font-size: 12px; }
            .up-health-table td { padding: 8px 12px; border-bottom: 1px solid #f0f0f0; }
            .up-health-table td:first-child { font-weight: 600; color: #1d2327; width: 180px; }
            .up-health-table td:last-child { color: #555; }
        </style>

        <!-- Header -->
        <div class="up-header">
            <?php
            $iconPath = plugin_dir_path(__FILE__).'assets/relintio-wp.svg';
    if (is_readable($iconPath)) { ?>
                <img src="<?php echo esc_url(plugins_url('assets/relintio-wp.svg', __FILE__)); ?>" alt="Relintio">
            <?php } ?>
            <h1>Relintio <span class="up-ver">v<?php echo esc_html(UP_WP_PLUGIN_VERSION); ?></span></h1>
        </div>

        <!-- Tabs -->
        <div class="up-tabs" id="up-tabs">
            <button class="up-tab active" data-panel="status">Overview</button>
            <button class="up-tab" data-panel="security">Security</button>
            <button class="up-tab" data-panel="cache">Cache</button>
            <button class="up-tab" data-panel="protection">Protection</button>
            <button class="up-tab" data-panel="paths">Path Rules</button>
            <button class="up-tab" data-panel="help">Help</button>
        </div>

        <!-- OVERVIEW PANEL -->
        <div class="up-panel active" id="up-panel-status">
            <?php
    // Sync status banner
    if (! $cacheExists) {
        echo '<div class="up-sync-banner up-sync-empty">⚠ No cached rules — the agent has not synced with the cloud yet. Enable protection and load a page to trigger the first sync.</div>';
    } elseif ($cacheAge > 7200) {
        echo '<div class="up-sync-banner up-sync-stale">⏳ Rules last synced '.esc_html(human_time_diff(time() - $cacheAge)).' ago — this is older than expected. Consider purging the cache.</div>';
    } else {
        echo '<div class="up-sync-banner up-sync-ok">✓ Cloud rules synced '.esc_html(human_time_diff(time() - $cacheAge)).' ago — protection is up to date.</div>';
    }
    ?>

            <div class="up-card">
                <h3><span class="up-card-icon">📊</span> System Status</h3>
                <div class="up-status-grid">
                    <div class="up-stat">
                        <div class="up-stat-label">Protection</div>
                        <div class="up-stat-value">
                            <span class="up-badge" style="background: <?php echo $enabled ? '#e6f4ea' : '#fce8e6'; ?>; color: <?php echo esc_attr($statusColor); ?>;">
                                <span class="up-badge-dot" style="background: <?php echo esc_attr($statusColor); ?>;"></span>
                                <?php echo esc_html($statusLabel); ?>
                            </span>
                        </div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Agent Version</div>
                        <div class="up-stat-value"><code><?php echo esc_html(UP_WP_PLUGIN_VERSION); ?></code></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">License</div>
                        <div class="up-stat-value"><code><?php echo esc_html($keyMasked); ?></code></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Domain</div>
                        <div class="up-stat-value" style="font-size:13px;"><?php echo esc_html($domain); ?></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Login Shield</div>
                        <div class="up-stat-value"><?php echo $protectLogin ? '<span style="color:#00a32a">✓ On</span>' : '<span style="color:#999">✗ Off</span>'; ?></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Sensitivity</div>
                        <div class="up-stat-value" style="text-transform:capitalize;"><?php echo esc_html($sensitivity); ?></div>
                    </div>
                </div>
            </div>

            <div class="up-card">
                <h3><span class="up-card-icon">🔌</span> Connection Test</h3>
                <p class="description">Verify that your WordPress site can reach the Relintio cloud API.</p>
                <div style="display:flex; align-items:center; gap:10px; margin-top:8px;">
                    <button type="button" class="up-conn-btn" id="up-test-conn">Test Connection</button>
                    <div class="up-conn-result" id="up-conn-result"></div>
                </div>
            </div>

            <div class="up-card">
                <h3><span class="up-card-icon">🔗</span> Quick Actions</h3>
                <div class="up-links">
                    <a href="<?php echo esc_url($dashboardUrl); ?>" target="_blank">🖥 Platform Console</a>
                    <a href="<?php echo esc_url($dashboardUrl.'/dashboard'); ?>" target="_blank">📈 Analytics</a>
                    <a href="<?php echo esc_url($dashboardUrl.'/settings?license_id='); ?>" target="_blank">⚙ Cloud Rules</a>
                    <a href="<?php echo esc_url($docsUrl); ?>" target="_blank">📖 WordPress Docs</a>
                    <a href="<?php echo esc_url($supportUrl); ?>" target="_blank">💬 Support</a>
                </div>
            </div>

            <div class="up-card">
                <h3><span class="up-card-icon">🏥</span> Health Checks</h3>
                <table class="up-health-table">
                    <tr><td>API Endpoint</td><td><code style="font-size:11px;"><?php echo esc_html($apiUrl); ?></code></td></tr>
                    <tr><td>wp_remote_post</td><td><?php echo function_exists('wp_remote_post') ? '✅ Available' : '❌ Missing'; ?></td></tr>
                    <tr><td>cURL Extension</td><td><?php echo function_exists('curl_init') ? '✅ Available' : '❌ Missing'; ?></td></tr>
                    <tr><td>OpenSSL</td><td><?php echo function_exists('openssl_decrypt') ? '✅ Available' : '❌ Missing'; ?></td></tr>
                    <tr><td>agent.php</td><td><?php echo file_exists(__DIR__.'/includes/agent.php') ? '✅ Present' : '❌ MISSING'; ?></td></tr>
                    <tr><td>Excluded Paths</td><td><code style="font-size:11px;"><?php echo esc_html(implode(', ', $except ?: ['(none)'])); ?></code></td></tr>
                    <?php if (! empty($only)) { ?>
                    <tr><td>Only Paths</td><td><code style="font-size:11px;"><?php echo esc_html(implode(', ', $only)); ?></code></td></tr>
                    <?php } ?>
                </table>
            </div>
        </div>

        <!-- SECURITY PANEL -->
        <div class="up-panel" id="up-panel-security">
            <?php if (! $cachedRules) { ?>
                <div class="up-sync-banner up-sync-empty">⚠ No cached rules available. Enable protection and visit your site once to pull rules from the cloud.</div>
            <?php } else { ?>
                <div class="up-card">
                    <h3><span class="up-card-icon">🛡</span> Active Protection Rules</h3>
                    <p class="description" style="margin-bottom:14px;">These rules are currently enforced by the agent, synced from your Relintio cloud configuration.</p>

                    <div class="up-sec-grid">
                        <div class="up-sec-item">
                            <div class="up-sec-icon">🌍</div>
                            <div>
                                <div class="up-sec-label">Geo-Firewall (<?php echo esc_html($geoMode); ?>)</div>
                                <div class="up-sec-val <?php echo $geoCount > 0 ? 'up-sec-active' : 'up-sec-na'; ?>">
                                    <?php echo $geoCount > 0 ? $geoCount.' countries' : 'Not configured'; ?>
                                </div>
                            </div>
                        </div>
                        <div class="up-sec-item">
                            <div class="up-sec-icon">🤖</div>
                            <div>
                                <div class="up-sec-label">Challenge Verification</div>
                                <div class="up-sec-val <?php echo $challengeOn ? 'up-sec-active' : 'up-sec-off'; ?>">
                                    <?php echo $challengeOn ? '✓ Enabled' : '✗ Disabled'; ?>
                                </div>
                            </div>
                        </div>
                        <div class="up-sec-item">
                            <div class="up-sec-icon">🔒</div>
                            <div>
                                <div class="up-sec-label">VPN / Proxy Shield</div>
                                <div class="up-sec-val <?php echo $vpnShield ? 'up-sec-active' : 'up-sec-off'; ?>">
                                    <?php echo $vpnShield ? '✓ Active' : '✗ Off'; ?>
                                </div>
                            </div>
                        </div>
                        <div class="up-sec-item">
                            <div class="up-sec-icon">🔍</div>
                            <div>
                                <div class="up-sec-label">SEO Safety</div>
                                <div class="up-sec-val <?php echo $seoSafety ? 'up-sec-active' : 'up-sec-off'; ?>">
                                    <?php echo $seoSafety ? '✓ Crawlers Whitelisted' : '✗ Off'; ?>
                                </div>
                            </div>
                        </div>
                        <div class="up-sec-item">
                            <div class="up-sec-icon">🕵️</div>
                            <div>
                                <div class="up-sec-label">Obsidian JS</div>
                                <div class="up-sec-val <?php echo $obsidianOn ? 'up-sec-active' : 'up-sec-na'; ?>">
                                    <?php echo $obsidianOn ? '✓ Injected' : '— Inactive'; ?>
                                </div>
                            </div>
                        </div>
                        <div class="up-sec-item">
                            <div class="up-sec-icon">⚡</div>
                            <div>
                                <div class="up-sec-label">Sensitivity</div>
                                <div class="up-sec-val" style="text-transform:capitalize;"><?php echo esc_html($sensitivity); ?></div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="up-card">
                    <h3><span class="up-card-icon">📋</span> Rule Breakdown</h3>
                    <div class="up-status-grid">
                        <div class="up-stat">
                            <div class="up-stat-label">Scanner User-Agents</div>
                            <div class="up-stat-value"><?php echo intval($uaCount); ?><span class="up-stat-sub">patterns</span></div>
                        </div>
                        <div class="up-stat">
                            <div class="up-stat-label">Banned ISPs</div>
                            <div class="up-stat-value"><?php echo intval($ispCount); ?><span class="up-stat-sub">providers</span></div>
                        </div>
                        <div class="up-stat">
                            <div class="up-stat-label">Geo <?php echo esc_html(ucfirst($geoMode)); ?></div>
                            <div class="up-stat-value"><?php echo intval($geoCount); ?><span class="up-stat-sub">countries</span></div>
                        </div>
                        <div class="up-stat">
                            <div class="up-stat-label">Rule Keys</div>
                            <div class="up-stat-value"><?php echo count(array_keys($cachedRules)); ?><span class="up-stat-sub">total</span></div>
                        </div>
                    </div>

                    <?php if ($geoCount > 0 && is_array($cachedRules['block_geo'])) { ?>
                    <div style="margin-top:12px;">
                        <div class="up-stat-label">Geo-Blocked Countries</div>
                        <div class="up-chips">
                            <?php foreach ($cachedRules['block_geo'] as $cc) { ?>
                                <span class="up-chip up-chip-warn"><?php echo esc_html(strtoupper($cc)); ?></span>
                            <?php } ?>
                        </div>
                    </div>
                    <?php } ?>

                    <?php if ($ispCount > 0 && is_array($cachedRules['banned_isps'])) { ?>
                    <div style="margin-top:12px;">
                        <div class="up-stat-label">Banned ISPs</div>
                        <div class="up-chips">
                            <?php foreach (array_slice($cachedRules['banned_isps'], 0, 20) as $isp) { ?>
                                <span class="up-chip up-chip-warn"><?php echo esc_html($isp); ?></span>
                            <?php } ?>
                            <?php if ($ispCount > 20) { ?>
                                <span class="up-chip">+<?php echo $ispCount - 20; ?> more</span>
                            <?php } ?>
                        </div>
                    </div>
                    <?php } ?>
                </div>

                <div class="up-card">
                    <h3><span class="up-card-icon">🔑</span> All Cached Rule Keys</h3>
                    <div class="up-chips">
                        <?php foreach (array_keys($cachedRules) as $key) { ?>
                            <span class="up-chip up-chip-info"><?php echo esc_html($key); ?></span>
                        <?php } ?>
                    </div>
                    <p class="description" style="margin-top:10px;">These keys are present in the locally cached rules file. Manage them from the <a href="<?php echo esc_url($dashboardUrl.'/settings'); ?>" target="_blank">Relintio Console</a>.</p>
                </div>
            <?php } ?>
        </div>

        <!-- CACHE PANEL -->
        <div class="up-panel" id="up-panel-cache">
            <div class="up-card">
                <h3><span class="up-card-icon">📦</span> Agent Cache</h3>
                <p class="description" style="margin-bottom:12px;">The agent caches protection rules locally to reduce API calls. Purge the cache to force a fresh rule download on the next request.</p>
                <div class="up-status-grid" style="margin-bottom:16px;">
                    <div class="up-stat">
                        <div class="up-stat-label">Cache Status</div>
                        <div class="up-stat-value"><?php echo $cacheExists ? '<span style="color:#00a32a">✓ Cached</span>' : '<span style="color:#d63638">✗ Empty</span>'; ?></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Cache Age</div>
                        <div class="up-stat-value"><?php echo $cacheExists ? esc_html(human_time_diff(time() - $cacheAge)) : '—'; ?></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Cache File</div>
                        <div class="up-stat-value" style="font-size:10px;word-break:break-all;"><code><?php echo esc_html($cacheFile); ?></code></div>
                    </div>
                    <div class="up-stat">
                        <div class="up-stat-label">Writable</div>
                        <div class="up-stat-value"><?php
                    if (is_dir($cacheDir) && is_writable($cacheDir)) {
                        echo '<span style="color:#00a32a">✓ Yes</span>';
                    } elseif (is_writable(sys_get_temp_dir())) {
                        echo '<span style="color:#c49b17">⚠ Dir pending</span>';
                    } else {
                        echo '<span style="color:#d63638">✗ No</span>';
                    }
    ?></div>
                    </div>
                </div>
                <div style="display:flex; align-items:center; gap:10px;">
                    <button type="button" class="up-conn-btn" id="up-purge-cache" style="background:#d63638;">🗑 Purge Agent Cache</button>
                    <div class="up-conn-result" id="up-purge-result"></div>
                </div>
            </div>
        </div>

        <!-- PROTECTION PANEL -->
        <div class="up-panel" id="up-panel-protection">
            <form method="post" action="options.php">
                <?php settings_fields('relintio-agent'); ?>

                <div class="up-card">
                    <h3><span class="up-card-icon">⚙</span> Protection Settings</h3>

                    <div class="up-field">
                        <div class="up-toggle">
                            <input type="hidden" name="<?php echo esc_attr(UP_OPT_ENABLED); ?>" value="0" />
                            <input type="checkbox" id="up-enabled" name="<?php echo esc_attr(UP_OPT_ENABLED); ?>" value="1" <?php checked(1, $enabled); ?> />
                            <label for="up-enabled" style="margin-bottom:0;">Enable Relintio Protection</label>
                        </div>
                        <p class="description">When enabled, the agent intercepts frontend requests and verifies them against the cloud.</p>
                    </div>

                    <div class="up-field">
                        <label for="up-license">API Key (License Key)</label>
                        <input type="password" autocomplete="off" class="regular-text" id="up-license" name="<?php echo esc_attr(UP_OPT_LICENSE_KEY); ?>" value="<?php echo esc_attr($licenseKey); ?>" />
                        <p class="description">Your license key from the Relintio dashboard. Keep this server-side only.</p>
                    </div>

                    <div class="up-field">
                        <div class="up-toggle">
                            <input type="hidden" name="<?php echo esc_attr(UP_OPT_PROTECT_LOGIN); ?>" value="0" />
                            <input type="checkbox" id="up-login" name="<?php echo esc_attr(UP_OPT_PROTECT_LOGIN); ?>" value="1" <?php checked(1, $protectLogin); ?> />
                            <label for="up-login" style="margin-bottom:0;">Protect wp-login.php</label>
                        </div>
                        <p class="description">⚠ Higher lockout risk. Enable only if you're experiencing brute-force attacks on your login page.</p>
                    </div>
                </div>

                <?php submit_button('Save Changes'); ?>
            </form>
        </div>

        <!-- PATHS PANEL -->
        <div class="up-panel" id="up-panel-paths">
            <form method="post" action="options.php">
                <?php settings_fields('relintio-agent'); ?>
                <!-- Hidden fields to preserve other settings -->
                <input type="hidden" name="<?php echo esc_attr(UP_OPT_ENABLED); ?>" value="<?php echo esc_attr($enabled); ?>" />
                <input type="hidden" name="<?php echo esc_attr(UP_OPT_LICENSE_KEY); ?>" value="<?php echo esc_attr($licenseKey); ?>" />
                <input type="hidden" name="<?php echo esc_attr(UP_OPT_PROTECT_LOGIN); ?>" value="<?php echo esc_attr($protectLogin); ?>" />

                <div class="up-card">
                    <h3><span class="up-card-icon">🎯</span> Only Protect These Paths <span style="color:#999;font-weight:400;">(optional)</span></h3>
                    <textarea class="large-text code" rows="6" name="<?php echo esc_attr(UP_OPT_ONLY_PATHS); ?>" placeholder="/checkout&#10;/account/*"><?php echo esc_textarea($onlyPaths); ?></textarea>
                    <p class="description">One per line. Supports prefix patterns ending with <code>*</code>. If empty, all frontend paths are protected.</p>
                </div>

                <div class="up-card">
                    <h3><span class="up-card-icon">🚫</span> Excluded Paths <span style="color:#999;font-weight:400;">(recommended)</span></h3>
                    <textarea class="large-text code" rows="6" name="<?php echo esc_attr(UP_OPT_EXCEPT_PATHS); ?>"><?php echo esc_textarea($exceptPaths); ?></textarea>
                    <p class="description">Default excludes admin, REST API, and cron to prevent break risk. Modify with care.</p>
                </div>

                <?php submit_button('Save Path Rules'); ?>
            </form>
        </div>

        <!-- HELP PANEL -->
        <div class="up-panel" id="up-panel-help">
            <div class="up-card">
                <h3><span class="up-card-icon">🚀</span> Getting Started</h3>
                <ol style="font-size:13px; color:#555; line-height:1.8;">
                    <li>Ensure your <strong>API Key</strong> is set in the Protection tab.</li>
                    <li>Enable protection and save. The agent starts intercepting requests immediately.</li>
                    <li>Monitor events in the <a href="<?php echo esc_url($dashboardUrl); ?>" target="_blank">Relintio Console</a>.</li>
                    <li>Start in <code>observe</code> mode (from the console), then switch to <code>enforce</code> once satisfied.</li>
                </ol>
            </div>

            <div class="up-help-grid">
                <div class="up-help-card">
                    <div style="font-size:28px;">📖</div>
                    <h4>WordPress Docs</h4>
                    <p>Installation, path rules, and troubleshooting.</p>
                    <a href="<?php echo esc_url($docsUrl); ?>" target="_blank">Read Documentation →</a>
                </div>
                <div class="up-help-card">
                    <div style="font-size:28px;">💬</div>
                    <h4>Support</h4>
                    <p>Contact the Relintio team directly.</p>
                    <a href="<?php echo esc_url($supportUrl); ?>" target="_blank">Get Help →</a>
                </div>
                <div class="up-help-card">
                    <div style="font-size:28px;">🔄</div>
                    <h4>Auto-Updates</h4>
                    <p>Plugin updates are delivered automatically via the platform.</p>
                    <span style="font-size:12px;color:#999;">No action required</span>
                </div>
                <div class="up-help-card">
                    <div style="font-size:28px;">🛡</div>
                    <h4>Fail-Open Design</h4>
                    <p>If the cloud is unreachable, your site operates normally.</p>
                    <span style="font-size:12px;color:#999;">Zero downtime risk</span>
                </div>
            </div>
        </div>

        <script>
        (function(){
            // Tab switching
            var tabs = document.querySelectorAll('.up-tab');
            tabs.forEach(function(tab) {
                tab.addEventListener('click', function() {
                    tabs.forEach(function(t){ t.classList.remove('active'); });
                    tab.classList.add('active');
                    document.querySelectorAll('.up-panel').forEach(function(p){ p.classList.remove('active'); });
                    document.getElementById('up-panel-' + tab.dataset.panel).classList.add('active');
                });
            });

            // Connection test
            var btn = document.getElementById('up-test-conn');
            var result = document.getElementById('up-conn-result');
            if (btn) {
                btn.addEventListener('click', function() {
                    result.textContent = 'Testing…';
                    result.style.color = '#999';
                    fetch('<?php echo esc_js($apiUrl); ?>/health', { method: 'GET', mode: 'cors' })
                        .then(function(r) {
                            if (r.ok) {
                                result.textContent = '✓ Connected to Relintio cloud.';
                                result.style.color = '#00a32a';
                            } else {
                                result.textContent = '✗ Cloud responded with status ' + r.status;
                                result.style.color = '#d63638';
                            }
                        })
                        .catch(function() {
                            result.textContent = '✗ Cannot reach Relintio cloud. Check your server\'s outbound connections.';
                            result.style.color = '#d63638';
                        });
                });
            }

            // Cache purge
            var purgeBtn = document.getElementById('up-purge-cache');
            var purgeResult = document.getElementById('up-purge-result');
            if (purgeBtn) {
                purgeBtn.addEventListener('click', function() {
                    purgeResult.textContent = 'Purging…';
                    purgeResult.style.color = '#999';
                    fetch(ajaxurl + '?action=up_purge_cache&_wpnonce=' + encodeURIComponent('<?php echo wp_create_nonce('up_purge_cache'); ?>'), { method: 'POST' })
                        .then(function(r) { return r.json(); })
                        .then(function(data) {
                            if (data.success) {
                                purgeResult.textContent = '✓ ' + data.data;
                                purgeResult.style.color = '#00a32a';
                            } else {
                                purgeResult.textContent = '✗ ' + (data.data || 'Failed');
                                purgeResult.style.color = '#d63638';
                            }
                        })
                        .catch(function() {
                            purgeResult.textContent = '✗ Request failed.';
                            purgeResult.style.color = '#d63638';
                        });
                });
            }
        })();
        </script>

    </div>
    <?php
}

function up_should_skip_request_by_context(): bool
{
    if (defined('WP_CLI') && WP_CLI) {
        return true;
    }
    if (defined('DOING_CRON') && DOING_CRON) {
        return true;
    }
    if (defined('DOING_AJAX') && DOING_AJAX) {
        return true;
    }
    if (defined('REST_REQUEST') && REST_REQUEST) {
        return true;
    }
    if (is_admin()) {
        return true;
    }

    return false;
}

function up_boot_protection(): void
{
    if (up_should_skip_request_by_context()) {
        return;
    }

    $enabled = (int) get_option(UP_OPT_ENABLED, 1);
    if ($enabled !== 1) {
        return;
    }

    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    if ($licenseKey === '') {
        return;
    }

    $protectLogin = (int) get_option(UP_OPT_PROTECT_LOGIN, 0) === 1;

    $except = up_normalize_lines_to_patterns((string) get_option(UP_OPT_EXCEPT_PATHS, ''));
    if ($except === []) {
        $except = up_default_except_paths();
    }

    if ($protectLogin) {
        $except = array_values(array_filter($except, static fn ($p) => $p !== '/wp-login.php'));
    }

    $only = up_normalize_lines_to_patterns((string) get_option(UP_OPT_ONLY_PATHS, ''));

    require_once __DIR__.'/includes/agent.php';

    $options = [
        'except_paths' => $except,
    ];
    if ($only !== []) {
        $options['only_paths'] = $only;
    }

    RelintioAgent::protect($licenseKey, $options);

    // WordPress-native non-blocking heartbeat (5-minute throttle via transient).
    // Uses wp_remote_post with 'blocking' => false — fire-and-forget, never delays page rendering.
    $hbTransientKey = 'up_hb_'.md5($licenseKey.($domain ?? 'unknown'));
    if (get_transient($hbTransientKey) === false) {
        set_transient($hbTransientKey, 1, 300); // 5-minute throttle
        // Encoded once, then signed and sent as the same string. Letting
        // wp_remote_post re-encode an array here would sign bytes that never
        // went on the wire.
        $hbBody = wp_json_encode([
            'license_key' => $licenseKey,
            'domain' => $domain ?? 'unknown',
            'agent_version' => UP_WP_PLUGIN_VERSION,
            'agent_kind' => 'wordpress',
            'timestamp' => time(),
        ]);

        wp_remote_post(rtrim(UP_PLATFORM_API_URL, '/').'/agent/heartbeat', [
            'blocking' => false,
            'timeout' => 0.01,
            'sslverify' => true,
            'headers' => array_merge(
                ['Content-Type' => 'application/json'],
                up_signing_headers($hbBody, $licenseKey)
            ),
            'body' => $hbBody,
        ]);
    }

    // WordPress-specific: inject Obsidian payload via wp_footer as a reliable
    // fallback. The PHP agent's ob_start approach can be bypassed by caching
    // plugins that apply gzip before the buffer callback fires.
    if (class_exists('RelintioAgent') && method_exists('RelintioAgent', 'getLastRules')) {
        $rules = RelintioAgent::getLastRules();
        if (! empty($rules['obsidian_active'])) {
            add_action('wp_footer', static function () use ($rules): void {
                if (method_exists('RelintioAgent', 'buildObsidianInjection')) {
                    $injection = RelintioAgent::buildObsidianInjection($rules);
                    if ($injection !== '') {
                        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
                        echo $injection;
                    }
                }
            }, 9999);
        }
    }
}

add_action('plugins_loaded', 'up_boot_protection', 0);

// --- Cache Purge ---

function up_flush_agent_cache(): array
{
    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    $domain = wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown';
    $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio';
    $deleted = [];

    // Main rules cache
    $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.md5($licenseKey.$domain).'.dat';
    if (is_file($cacheFile)) {
        @unlink($cacheFile);
        $deleted[] = 'rules';
    }

    // rDNS cache files
    if (is_dir($cacheDir)) {
        foreach (glob($cacheDir.DIRECTORY_SEPARATOR.'rdns_*.json') as $f) {
            @unlink($f);
            $deleted[] = basename($f);
        }
    }

    // Rate limiter state
    $rlDir = $cacheDir.DIRECTORY_SEPARATOR.'rl';
    if (is_dir($rlDir)) {
        foreach (glob($rlDir.DIRECTORY_SEPARATOR.'*.json') as $f) {
            @unlink($f);
        }
        $deleted[] = 'rate_limiter';
    }

    return $deleted;
}

add_action('wp_ajax_up_purge_cache', function () {
    if (! current_user_can('manage_options')) {
        wp_send_json_error('Unauthorized', 403);
    }
    check_ajax_referer('up_purge_cache');

    // 1. Local file purge
    $deleted = up_flush_agent_cache();

    // 2. Broadcast to platform API (bumps rules_version so all remote agents re-sync)
    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    $remoteOk = false;
    if ($licenseKey !== '') {
        $purgeUrl = rtrim(UP_PLATFORM_API_URL, '/').'/agent/purge-cache';
        $purgeBody = wp_json_encode(['license_key' => $licenseKey]);

        $res = wp_remote_post($purgeUrl, [
            'timeout' => 10,
            'sslverify' => true,
            'headers' => array_merge(
                ['Content-Type' => 'application/json', 'Accept' => 'application/json'],
                up_signing_headers($purgeBody, $licenseKey)
            ),
            'body' => $purgeBody,
        ]);
        if (! is_wp_error($res)) {
            $code = (int) wp_remote_retrieve_response_code($res);
            $remoteOk = ($code >= 200 && $code < 300);
        }
    }

    $parts = [];
    if (! empty($deleted)) {
        $parts[] = 'Local: '.implode(', ', $deleted);
    } else {
        $parts[] = 'Local cache was already empty';
    }
    $parts[] = $remoteOk ? 'Remote: agents will re-sync' : 'Remote: signal not confirmed';

    wp_send_json_success(implode(' · ', $parts));
});

// --- Self-Update (self-hosted distribution — not WordPress.org) ---

/**
 * Calls the platform's update-check endpoint. Fail-open: returns null on any
 * transport/HTTP failure so a down API never breaks wp-admin or blocks the
 * site's own traffic handling.
 */
function up_wp_update_check(string $licenseKey, string $domain): ?array
{
    if ($licenseKey === '') {
        return null;
    }

    $updateBody = wp_json_encode([
        'license_key' => $licenseKey,
        'domain' => $domain,
        'current_version' => UP_WP_PLUGIN_VERSION,
    ]);

    $res = wp_remote_post(UP_UPDATE_API_BASE.'/wp/plugin/update-check', [
        'timeout' => 10,
        'sslverify' => true,
        'headers' => array_merge(
            ['Content-Type' => 'application/json', 'Accept' => 'application/json'],
            up_signing_headers($updateBody, $licenseKey)
        ),
        'body' => $updateBody,
    ]);

    if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
        return null;
    }

    $data = json_decode((string) wp_remote_retrieve_body($res), true);

    return is_array($data) ? $data : null;
}

/**
 * pre_set_site_transient_update_plugins — tells WordPress core whether an
 * update exists. Result is cached in its own transient (independent of
 * WordPress's own transient lifecycle) so this doesn't add an unbounded
 * caller against the platform's agent API on every admin page load.
 */
function up_check_for_plugin_update($transient)
{
    if (! is_object($transient) || ! isset($transient->checked)) {
        return $transient;
    }

    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    if ($licenseKey === '') {
        return $transient;
    }

    $pluginFile = plugin_basename(__FILE__);
    $domain = (string) (wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown');
    $forceCheck = isset($_GET['force-check']);

    $data = $forceCheck ? null : get_transient(UP_UPDATE_CACHE_KEY);
    if (! is_array($data)) {
        $data = up_wp_update_check($licenseKey, $domain);
        if (is_array($data)) {
            set_transient(UP_UPDATE_CACHE_KEY, $data, UP_UPDATE_CACHE_TTL);
        }
    }

    if (! is_array($data)) {
        // API unreachable — leave the transient untouched (fail-open).
        return $transient;
    }

    unset($transient->response[$pluginFile], $transient->no_update[$pluginFile]);

    $item = (object) [
        'id' => 'relintio.com/plugins/'.UP_WP_SLUG,
        'slug' => UP_WP_SLUG,
        'plugin' => $pluginFile,
        'new_version' => (string) ($data['new_version'] ?? UP_WP_PLUGIN_VERSION),
        'url' => (string) ($data['url'] ?? ''),
        'package' => (string) ($data['package'] ?? ''),
        'tested' => '7.0',
        'requires' => '5.0',
        'requires_php' => '7.4',
    ];

    if (! empty($data['update_available']) && $item->package !== '') {
        $transient->response[$pluginFile] = $item;
    } else {
        $item->package = '';
        $transient->no_update[$pluginFile] = $item;
    }

    return $transient;
}
add_filter('pre_set_site_transient_update_plugins', 'up_check_for_plugin_update');

/**
 * plugins_api — powers the "View version x.x details" modal on the Plugins
 * screen for our slug only; every other plugin's lookup passes through.
 */
function up_plugins_api_info($result, $action, $args)
{
    if ($action !== 'plugin_information' || ! isset($args->slug) || $args->slug !== UP_WP_SLUG) {
        return $result;
    }

    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    if ($licenseKey === '') {
        return $result;
    }

    $domain = (string) (wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown');

    $infoBody = wp_json_encode(['license_key' => $licenseKey, 'domain' => $domain]);

    $res = wp_remote_post(UP_UPDATE_API_BASE.'/wp/plugin/info', [
        'timeout' => 10,
        'sslverify' => true,
        'headers' => array_merge(
            ['Content-Type' => 'application/json', 'Accept' => 'application/json'],
            up_signing_headers($infoBody, $licenseKey)
        ),
        'body' => $infoBody,
    ]);

    if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
        return $result;
    }

    $data = json_decode((string) wp_remote_retrieve_body($res), true);
    if (! is_array($data)) {
        return $result;
    }

    return (object) [
        'name' => (string) ($data['name'] ?? 'Relintio Agent'),
        'slug' => UP_WP_SLUG,
        'version' => (string) ($data['version'] ?? UP_WP_PLUGIN_VERSION),
        'author' => (string) ($data['author'] ?? 'Relintio'),
        'homepage' => (string) ($data['homepage'] ?? ''),
        'sections' => (array) ($data['sections'] ?? []),
    ];
}
add_filter('plugins_api', 'up_plugins_api_info', 10, 3);

/**
 * upgrader_pre_download — the transient's cached `package` URL carries a
 * 15-minute download token and can be hours old by the time WordPress
 * actually fetches it (its own transient is cached far longer than that).
 * Re-mint a fresh token right before download instead of trusting the
 * stale one, so updates never fail on an expired link.
 */
function up_pre_download_package($reply, $package, $upgrader)
{
    if (! is_string($package) || ! str_contains($package, '/wp/plugin/download')) {
        return $reply;
    }

    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    if ($licenseKey === '') {
        return $reply;
    }

    $domain = (string) (wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown');
    $data = up_wp_update_check($licenseKey, $domain);
    $freshPackage = is_array($data) ? (string) ($data['package'] ?? '') : '';
    if ($freshPackage === '') {
        return $reply;
    }

    if (! function_exists('download_url')) {
        require_once ABSPATH.'wp-admin/includes/file.php';
    }

    $tmpFile = download_url($freshPackage);

    return is_wp_error($tmpFile) ? $reply : $tmpFile;
}
add_filter('upgrader_pre_download', 'up_pre_download_package', 10, 3);

/**
 * upgrader_process_complete — drop the cached update-check result once we've
 * actually updated, so the settings screen and Plugins list reflect the new
 * version immediately instead of waiting out the cache TTL.
 */
function up_after_plugin_update($upgrader, array $hookExtra): void
{
    if (($hookExtra['action'] ?? '') !== 'update' || ($hookExtra['type'] ?? '') !== 'plugin') {
        return;
    }

    $plugins = (array) ($hookExtra['plugins'] ?? []);
    if (! in_array(plugin_basename(__FILE__), $plugins, true)) {
        return;
    }

    delete_transient(UP_UPDATE_CACHE_KEY);
}
add_action('upgrader_process_complete', 'up_after_plugin_update', 10, 2);

/**
 * The settings screen already promises "Plugin updates are delivered
 * automatically via the platform. No action required." WordPress's own
 * per-plugin auto-update toggle defaults to off, so force it on for this
 * slug to actually deliver on that promise; every other plugin's decision
 * passes through untouched.
 */
function up_force_auto_update($update, $item)
{
    if (isset($item->slug) && $item->slug === UP_WP_SLUG) {
        return true;
    }

    return $update;
}
add_filter('auto_update_plugin', 'up_force_auto_update', 10, 2);

// --- Admin Bar Node (LiteSpeed-style) ---

function up_admin_bar_menu(WP_Admin_Bar $bar): void
{
    if (! current_user_can('manage_options')) {
        return;
    }

    $enabled = (int) get_option(UP_OPT_ENABLED, 1);
    $statusIcon = $enabled ? '🛡' : '⏸';
    $statusText = $enabled ? 'Active' : 'Off';

    $bar->add_node([
        'id' => 'relintio',
        'title' => $statusIcon.' Relintio <span style="font-size:10px;opacity:0.6;margin-left:4px;">'.$statusText.'</span>',
        'href' => admin_url('admin.php?page=relintio-agent'),
        'meta' => ['class' => 'relintio-bar'],
    ]);

    $bar->add_node([
        'id' => 'relintio-purge',
        'parent' => 'relintio',
        'title' => '🗑 Purge Cache',
        'href' => '#',
        'meta' => [
            'onclick' => 'fetch(ajaxurl+"?action=up_purge_cache&_wpnonce='.wp_create_nonce('up_purge_cache').'",{method:"POST"}).then(function(r){return r.json()}).then(function(d){alert(d.success?"✓ "+d.data:"✗ "+d.data)});return false;',
        ],
    ]);

    $bar->add_node([
        'id' => 'relintio-settings',
        'parent' => 'relintio',
        'title' => '⚙ Settings',
        'href' => admin_url('admin.php?page=relintio-agent'),
    ]);

    $bar->add_node([
        'id' => 'relintio-diag',
        'parent' => 'relintio',
        'title' => '🔍 Diagnostics',
        'href' => admin_url('admin.php?page=relintio-agent-diagnostics'),
    ]);

    $apiUrl = UP_PLATFORM_API_URL;
    $dashUrl = up_platform_web_url($apiUrl);
    $bar->add_node([
        'id' => 'relintio-console',
        'parent' => 'relintio',
        'title' => '🖥 Platform Console',
        'href' => $dashUrl,
        'meta' => ['target' => '_blank'],
    ]);
}

add_action('admin_bar_menu', 'up_admin_bar_menu', 80);

// --- Dashboard Widget ---

function up_dashboard_widget(): void
{
    wp_add_dashboard_widget(
        'relintio_dashboard',
        '🛡 Relintio',
        'up_render_dashboard_widget'
    );
}

function up_render_dashboard_widget(): void
{
    $enabled = (int) get_option(UP_OPT_ENABLED, 1);
    $statusColor = $enabled ? '#00a32a' : '#d63638';
    $statusLabel = $enabled ? 'Active' : 'Disabled';

    $licenseKey = trim((string) get_option(UP_OPT_LICENSE_KEY, ''));
    $domain = wp_parse_url(home_url(), PHP_URL_HOST) ?: 'unknown';
    $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio';
    $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.md5($licenseKey.$domain).'.dat';
    $cacheExists = file_exists($cacheFile);
    $cacheAge = $cacheExists ? (time() - filemtime($cacheFile)).'s' : '—';

    $apiUrl = UP_PLATFORM_API_URL;
    $dashUrl = up_platform_web_url($apiUrl);

    ?>
    <style>
        .up-dw { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        .up-dw-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 12px; }
        .up-dw-item { background: #f9f9f9; border-radius: 6px; padding: 10px; }
        .up-dw-label { font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: #999; margin-bottom: 3px; }
        .up-dw-val { font-size: 14px; font-weight: 700; color: #1d2327; }
        .up-dw-links { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0; }
        .up-dw-links a { display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 600; text-decoration: none; border: 1px solid #ddd; color: #555; transition: all 0.2s; }
        .up-dw-links a:hover { border-color: #6c3baa; color: #6c3baa; }
        .up-dw-purge { background: #d63638; color: #fff; border: none; padding: 6px 14px; border-radius: 4px; font-size: 11px; font-weight: 700; cursor: pointer; }
        .up-dw-purge:hover { background: #b52e30; }
        .up-dw-footer { margin-top: 12px; padding-top: 10px; border-top: 1px solid #eee; text-align: center; }
        .up-dw-footer a { font-size: 11px; color: #6c3baa; text-decoration: none; font-weight: 600; }
    </style>
    <div class="up-dw">
        <div class="up-dw-grid">
            <div class="up-dw-item">
                <div class="up-dw-label">Protection</div>
                <div class="up-dw-val" style="color:<?php echo esc_attr($statusColor); ?>;"><?php echo esc_html($statusLabel); ?></div>
            </div>
            <div class="up-dw-item">
                <div class="up-dw-label">Cache Age</div>
                <div class="up-dw-val"><?php echo esc_html($cacheAge); ?></div>
            </div>
        </div>
        <button type="button" class="up-dw-purge" onclick="fetch(ajaxurl+'?action=up_purge_cache&_wpnonce=<?php echo wp_create_nonce('up_purge_cache'); ?>',{method:'POST'}).then(function(r){return r.json()}).then(function(d){alert(d.success?'✓ '+d.data:'✗ '+d.data);location.reload();})">
            🗑 Purge Cache
        </button>
        <div class="up-dw-links">
            <a href="<?php echo esc_url(admin_url('admin.php?page=relintio-agent')); ?>">⚙ Settings</a>
            <a href="<?php echo esc_url($dashUrl); ?>" target="_blank">🖥 Console</a>
            <a href="<?php echo esc_url(rtrim($dashUrl, '/').'/docs/wordpress'); ?>" target="_blank">📖 Docs</a>
            <a href="<?php echo esc_url(rtrim($dashUrl, '/').'/pricing'); ?>" target="_blank">💰 Pricing</a>
        </div>
        <div class="up-dw-footer">
            <a href="https://relintio.com" target="_blank" rel="noopener">Powered by Relintio — Cloud Security for WordPress</a>
        </div>
    </div>
    <?php
}

add_action('wp_dashboard_setup', 'up_dashboard_widget');
