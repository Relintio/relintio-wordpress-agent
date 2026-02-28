<?php
/**
 * Plugin Name: UltimateProtector
 * Description: AuraGuardian cloud security agent for WordPress.
 * Version: 1.0.1
 * Author: UltimateProtector
 */

if (! defined('ABSPATH')) {
    exit;
}

define('UP_WP_PLUGIN_VERSION', '1.0.1');
define('UP_PLATFORM_API_URL', '{{API_URL}}');
define('UP_DEFAULT_LICENSE_KEY', '{{LICENSE_KEY}}');

const UP_OPT_ENABLED = 'up_enabled';
const UP_OPT_LICENSE_KEY = 'up_license_key';
const UP_OPT_ONLY_PATHS = 'up_only_paths';
const UP_OPT_EXCEPT_PATHS = 'up_except_paths';
const UP_OPT_PROTECT_LOGIN = 'up_protect_login';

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
        'UltimateProtector',
        'UltimateProtector',
        'manage_options',
        'ultimateprotector',
        'up_render_settings_page',
        up_admin_menu_icon(),
        56
    );

    // Ensure there is always a visible “Settings” submenu too.
    add_submenu_page(
        'ultimateprotector',
        'Settings',
        'Settings',
        'manage_options',
        'ultimateprotector',
        'up_render_settings_page'
    );
}

add_action('admin_menu', 'up_admin_menu');

function up_admin_menu_icon(): string
{
    $iconPath = plugin_dir_path(__FILE__).'assets/auraguard-wp.svg';
    if (is_readable($iconPath)) {
        $svg = file_get_contents($iconPath);
        if (is_string($svg) && $svg !== '') {
            // Data URL avoids any server MIME-type / SVG upload restrictions.
            return 'data:image/svg+xml;base64,' . base64_encode($svg);
        }
    }

    return 'dashicons-shield';
}

function up_plugin_action_links(array $links): array
{
    $settingsUrl = admin_url('admin.php?page=ultimateprotector');
    array_unshift($links, '<a href="' . esc_url($settingsUrl) . '">' . esc_html__('Settings') . '</a>');
    return $links;
}

add_filter('plugin_action_links_' . plugin_basename(__FILE__), 'up_plugin_action_links');

function up_register_settings(): void
{
    register_setting('ultimateprotector', UP_OPT_ENABLED, ['type' => 'integer', 'sanitize_callback' => 'absint']);
    register_setting('ultimateprotector', UP_OPT_PROTECT_LOGIN, ['type' => 'integer', 'sanitize_callback' => 'absint']);
    register_setting('ultimateprotector', UP_OPT_LICENSE_KEY, ['type' => 'string', 'sanitize_callback' => 'sanitize_text_field']);
    register_setting('ultimateprotector', UP_OPT_ONLY_PATHS, ['type' => 'string', 'sanitize_callback' => 'sanitize_textarea_field']);
    register_setting('ultimateprotector', UP_OPT_EXCEPT_PATHS, ['type' => 'string', 'sanitize_callback' => 'sanitize_textarea_field']);
}

add_action('admin_init', 'up_register_settings');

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
    $dashboardUrl = preg_replace('~/api$~', '', $apiUrl) ?: $apiUrl;
    $docsUrl = rtrim($dashboardUrl, '/').'/docs/wordpress';
    $supportUrl = rtrim($dashboardUrl, '/').'/contact';

    $statusLabel = $enabled === 1 ? 'Enabled' : 'Disabled';
    $statusClass = $enabled === 1 ? 'up-status-enabled' : 'up-status-disabled';

    ?>
    <div class="wrap">
        <h1>UltimateProtector</h1>

        <style>
            .up-card{background:#fff;border:1px solid #dcdcde;border-radius:8px;padding:16px;margin:16px 0;}
            .up-grid{display:grid;grid-template-columns:1fr;gap:12px;}
            @media (min-width: 900px){.up-grid{grid-template-columns:1fr 1fr;}}
            .up-status{display:inline-flex;align-items:center;gap:8px;font-weight:600;}
            .up-dot{width:10px;height:10px;border-radius:99px;display:inline-block;}
            .up-status-enabled .up-dot{background:#00a32a;}
            .up-status-disabled .up-dot{background:#d63638;}
            .up-links a{margin-right:12px;}
        </style>

        <div class="up-card">
            <div class="up-grid">
                <div>
                    <p class="up-status <?php echo esc_attr($statusClass); ?>">
                        <span class="up-dot" aria-hidden="true"></span>
                        Status: <?php echo esc_html($statusLabel); ?>
                    </p>
                    <p class="description">Version: <code><?php echo esc_html(UP_WP_PLUGIN_VERSION); ?></code></p>
                </div>

                <div class="up-links">
                    <strong>Quick links</strong><br>
                    <a href="<?php echo esc_url($dashboardUrl); ?>" target="_blank" rel="noopener noreferrer">Open platform</a>
                    <a href="<?php echo esc_url($docsUrl); ?>" target="_blank" rel="noopener noreferrer">Documentation</a>
                    <a href="<?php echo esc_url($supportUrl); ?>" target="_blank" rel="noopener noreferrer">Support</a>
                </div>
            </div>

            <p>Platform API: <code><?php echo esc_html($apiUrl); ?></code></p>
        </div>

        <form method="post" action="options.php">
            <?php settings_fields('ultimateprotector'); ?>

            <table class="form-table" role="presentation">
                <tr>
                    <th scope="row">Enabled</th>
                    <td>
                        <input type="hidden" name="<?php echo esc_attr(UP_OPT_ENABLED); ?>" value="0" />
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(UP_OPT_ENABLED); ?>" value="1" <?php checked(1, $enabled); ?> />
                            Protect frontend requests
                        </label>
                    </td>
                </tr>

                <tr>
                    <th scope="row">API Key (license key)</th>
                    <td>
                        <input type="password" autocomplete="off" class="regular-text" name="<?php echo esc_attr(UP_OPT_LICENSE_KEY); ?>" value="<?php echo esc_attr($licenseKey); ?>" />
                        <p class="description">Keep this server-side only. Do not paste into themes or client-side JS.</p>
                    </td>
                </tr>

                <tr>
                    <th scope="row">Protect wp-login.php</th>
                    <td>
                        <input type="hidden" name="<?php echo esc_attr(UP_OPT_PROTECT_LOGIN); ?>" value="0" />
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(UP_OPT_PROTECT_LOGIN); ?>" value="1" <?php checked(1, $protectLogin); ?> />
                            Enable protection on the login page (higher lockout risk)
                        </label>
                    </td>
                </tr>

                <tr>
                    <th scope="row">Only protect these paths (optional)</th>
                    <td>
                        <textarea class="large-text code" rows="6" name="<?php echo esc_attr(UP_OPT_ONLY_PATHS); ?>" placeholder="/checkout\n/account/*\n"><?php echo esc_textarea($onlyPaths); ?></textarea>
                        <p class="description">One per line. Supports prefix patterns ending with <code>*</code> (example: <code>/account/*</code>).</p>
                    </td>
                </tr>

                <tr>
                    <th scope="row">Except these paths (recommended)</th>
                    <td>
                        <textarea class="large-text code" rows="6" name="<?php echo esc_attr(UP_OPT_EXCEPT_PATHS); ?>"><?php echo esc_textarea($exceptPaths); ?></textarea>
                        <p class="description">Default excludes admin, REST and cron to reduce break risk.</p>
                    </td>
                </tr>
            </table>

            <?php submit_button('Save Changes'); ?>
        </form>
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

    require_once __DIR__.'/agent.php';

    $options = [
        'except_paths' => $except,
    ];
    if ($only !== []) {
        $options['only_paths'] = $only;
    }

    UltimateProtector::protect($licenseKey, $options);
}

add_action('plugins_loaded', 'up_boot_protection', 0);
