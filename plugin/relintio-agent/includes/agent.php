<?php

/**
 * Relintio Protection Agent (PHP)
 *
 * Thin-client agent that connects to the Relintio API, retrieves
 * your encrypted protection ruleset, and enforces it at the edge.
 *
 * @version  2.8.1
 *
 * @link     https://relintio.com/docs
 *
 * @license  Proprietary — see https://relintio.com/legal/terms
 */
if (! class_exists('RelintioAgent')) {
    class RelintioAgent
    {
        private const VERSION = '2.8.1';

        private const CACHE_TTL = 10;

        private const HEARTBEAT_INTERVAL = 300; // 5 minutes

        private const MAX_UA_LENGTH = 1024;

        private const LOG_BATCH_SIZE = 20;

        /**
         * Fraction of clean traffic reported to the platform.
         *
         * Must match UsageMeterService::ALLOW_SAMPLE_RATE, and the compiled
         * engine's AgentPayloadService::LOG_ALLOW_SAMPLE_RATE. All three feed
         * one meter: the platform multiplies a reported ALLOW back up by this
         * rate to estimate real traffic, and that correction is only valid if
         * every agent samples at the same rate. This plugin used to report all
         * of it, which made the same plan worth a hundred times more here than
         * on the compiled engine.
         */
        private const ALLOW_SAMPLE_RATE = 0.01;

        // --- Additive scoring thresholds (ported from OG engine) ---
        private const THRESHOLDS = [
            'ALLOW' => 0, 'SLOW' => 40, 'CHALLENGE' => 60, 'DECOY' => 75, 'BLOCK' => 85,
        ];

        // --- Token-bucket rate limiter ---
        private const RL_RATE_PER_SEC = 8;

        private const RL_BURST = 24;

        private const RL_ROUTE_MULTIPLIERS = [
            '^/login' => 0.4,
            '^/auth' => 0.4,
            '^/api/' => 0.7,
            '^/assets/' => 2.0,
            '^/wp-login' => 0.4,
            '^/wp-admin' => 0.5,
        ];

        private const DECOY_HTML = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Scheduled Maintenance</title><style>body{background:#0a0a0a;color:#aaa;font-family:system-ui;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}.box{text-align:center;max-width:480px}h1{font-size:1.5rem;color:#fff;margin:0 0 1rem}p{color:#666;font-size:.875rem}</style></head><body><div class="box"><h1>Scheduled Maintenance</h1><p>We are currently performing scheduled maintenance. Please try again later.</p><p style="color:#444;font-size:.75rem;margin-top:2rem">ETA: ~15 minutes</p></div></body></html>';

        /**
         * Branded block page HTML — premium Relintio design.
         * Placeholders: {{IP}}, {{REASON}}, {{RAY_ID}}, {{TIME}}
         */
        private const BRANDED_BLOCK_HTML = '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access Denied — Relintio</title><style>*{margin:0;padding:0;box-sizing:border-box}body{background:#08080c;color:#d4d4d8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;overflow:hidden}.bg{position:fixed;inset:0;z-index:0}.bg::before{content:"";position:absolute;top:-50%;left:-50%;width:200%;height:200%;background:radial-gradient(ellipse at 30% 20%,rgba(99,102,241,.08) 0%,transparent 60%),radial-gradient(ellipse at 70% 80%,rgba(244,63,94,.06) 0%,transparent 60%);animation:drift 20s ease-in-out infinite alternate}@keyframes drift{0%{transform:translate(0,0) rotate(0deg)}100%{transform:translate(30px,-20px) rotate(2deg)}}.card{position:relative;z-index:1;max-width:520px;width:90%;background:rgba(15,15,20,.85);border:1px solid rgba(255,255,255,.08);border-radius:20px;padding:48px 40px;text-align:center;backdrop-filter:blur(40px);-webkit-backdrop-filter:blur(40px);box-shadow:0 25px 50px -12px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.05)}.shield{width:64px;height:64px;margin:0 auto 24px;position:relative}.shield svg{width:100%;height:100%;filter:drop-shadow(0 0 20px rgba(99,102,241,.3))}.shield::after{content:"";position:absolute;inset:-4px;border-radius:50%;background:conic-gradient(from 0deg,transparent 0%,rgba(99,102,241,.4) 25%,transparent 50%,rgba(244,63,94,.4) 75%,transparent 100%);animation:spin 3s linear infinite;mask:radial-gradient(farthest-side,transparent calc(100% - 2px),#000 calc(100% - 2px));-webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 2px),#000 calc(100% - 2px))}@keyframes spin{to{transform:rotate(360deg)}}h1{font-size:24px;font-weight:700;color:#fff;margin-bottom:8px;letter-spacing:-.02em}.subtitle{font-size:15px;color:#71717a;line-height:1.5;margin-bottom:32px}.meta{background:rgba(0,0,0,.4);border:1px solid rgba(255,255,255,.06);border-radius:12px;padding:16px 20px;text-align:left;font-family:"SF Mono","Cascadia Code","Fira Code",monospace;font-size:12px;color:#52525b}.meta .row{display:flex;justify-content:space-between;padding:4px 0}.meta .row+.row{border-top:1px solid rgba(255,255,255,.04)}.meta .label{color:#71717a}.meta .value{color:#a1a1aa;text-align:right;max-width:60%;word-break:break-all}.footer{margin-top:32px;font-size:11px;color:#3f3f46}.footer a{color:#6366f1;text-decoration:none;font-weight:500}.footer a:hover{text-decoration:underline}@media(max-width:480px){.card{padding:32px 24px}h1{font-size:20px}}</style></head><body><div class="bg"></div><div class="card"><div class="shield"><svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2L3 7v5c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" fill="url(#g)" opacity=".15"/><path d="M12 2L3 7v5c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" stroke="url(#g)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M9 12l2 2 4-4" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><defs><linearGradient id="g" x1="3" y1="2" x2="21" y2="24" gradientUnits="userSpaceOnUse"><stop stop-color="#818cf8"/><stop offset="1" stop-color="#f43f5e"/></linearGradient></defs></svg></div><h1>Access Denied</h1><p class="subtitle">This request has been blocked by the site&#39;s security system.</p><div class="meta"><div class="row"><span class="label">Ray ID</span><span class="value">{{RAY_ID}}</span></div><div class="row"><span class="label">Your IP</span><span class="value">{{IP}}</span></div><div class="row"><span class="label">Reason</span><span class="value">{{REASON}}</span></div><div class="row"><span class="label">Time</span><span class="value">{{TIME}}</span></div></div><p class="footer">Protected by <a href="https://relintio.com" target="_blank" rel="noopener">Relintio</a></p></div></body></html>';

        private const SEO_HOSTS = [
            'googlebot.com', 'google.com', 'search.msn.com',
            'yandex.ru', 'yandex.net', 'yandex.com',
            'crawl.yahoo.net', 'yahoo.com',
            'baidu.com', 'baidu.jp',
            'naver.com', 'seznam.cz', 'sogou.com',
            'duckduckgo.com', 'bing.com',
            'facebookexternalhit.com', 'facebook.com',
            'twitterbot.com', 'twitter.com',
            'linkedinbot.com', 'linkedin.com',
            'applebot.apple.com', 'apple.com',
            'pinterestbot.com', 'pinterest.com',
        ];

        private static ?array $logBuffer = null;

        private static string $licenseKey = '';

        private static string $apiUrl = '';

        private static ?array $lastRules = null;

        /**
         * Initialize protection for the current request.
         *
         * @param  string  $licenseKey  Your Relintio license key
         * @param  array<string,mixed>  $options  Optional: 'only_paths', 'except_paths', 'api_url'
         */
        public static function protect(string $licenseKey, array $options = []): void
        {
            self::$licenseKey = $licenseKey;
            self::$apiUrl = $options['api_url']
                ?? (defined('UP_PLATFORM_API_URL') ? UP_PLATFORM_API_URL : '{{API_URL}}');

            $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
            $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
            $path = strtolower(parse_url($uri, PHP_URL_PATH) ?: '/');

            // Path filtering (supports trailing * wildcards, e.g. /wp-admin/*)
            if (! empty($options['only_paths'])) {
                $match = false;
                foreach ($options['only_paths'] as $p) {
                    if (self::pathMatches($path, $p)) {
                        $match = true;
                        break;
                    }
                }
                if (! $match) {
                    return;
                }
            }
            if (! empty($options['except_paths'])) {
                foreach ($options['except_paths'] as $p) {
                    if (self::pathMatches($path, $p)) {
                        return;
                    }
                }
            }

            // Static asset bypass
            if (preg_match('/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map|webp|avif)$/i', $path)) {
                return;
            }

            $rules = self::loadRules($licenseKey, self::$apiUrl, $host);
            if (empty($rules)) {
                return;
            }

            if (! empty($rules['bypass_paths'])) {
                foreach ($rules['bypass_paths'] as $p) {
                    if (self::pathMatches($path, $p)) {
                        return;
                    }
                }
            }

            $isCurlSafe = false;
            $curlSafetyPaths = $rules['curl_safety_paths'] ?? [];
            if (is_array($curlSafetyPaths)) {
                foreach ($curlSafetyPaths as $cspPattern) {
                    if (self::pathMatches($path, $cspPattern)) {
                        $isCurlSafe = true;
                        break;
                    }
                }
            }

            self::$lastRules = $rules;

            // Fire heartbeat (throttled to every 5 minutes via file cache).
            self::sendHeartbeat($host);

            self::enforce($rules, $path, $isCurlSafe);
        }

        /**
         * Get the last decoded ruleset (for WordPress plugin integration).
         */
        public static function getLastRules(): ?array
        {
            return self::$lastRules;
        }

        /**
         * Fetch and cache the protection ruleset from the API.
         */
        private static function loadRules(string $key, string $apiUrl, string $host): array
        {
            $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio';
            $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.md5($key.$host).'.dat';
            $cacheMac = $cacheFile.'.mac';
            $staleRules = null;

            if (is_file($cacheFile) && is_file($cacheMac)) {
                $cached = @file_get_contents($cacheFile);
                $storedMac = @file_get_contents($cacheMac);
                if ($cached !== false && $storedMac !== false) {
                    // Verify cache integrity — prevents cache poisoning on shared hosting
                    $expectedMac = hash_hmac('sha256', $cached, $key);
                    if (! hash_equals($expectedMac, $storedMac)) {
                        // Tampered with, and only then. This unlink used to run
                        // on the way past a cache that had verified and merely
                        // gone stale, which threw the last good policy away
                        // before the refresh that might replace it — so a sync
                        // that then failed left the next process with nothing
                        // to enforce.
                        @unlink($cacheFile);
                        @unlink($cacheMac);
                    } else {
                        $data = @json_decode($cached, true);
                        if (is_array($data)) {
                            if (isset($data['_status'])) {
                                return [];
                            }
                            $staleRules = self::sanitizeRules($data);
                            if ((time() - filemtime($cacheFile)) < self::syncTtl($key, $host)) {
                                return $staleRules;
                            }
                        } else {
                            // Verified bytes that are not a ruleset: unreadable
                            // rather than hostile, but there is nothing here to
                            // fall back on, so clear it and re-fetch.
                            @unlink($cacheFile);
                            @unlink($cacheMac);
                        }
                    }
                }
            }

            $payload = self::httpPost(
                rtrim($apiUrl, '/').'/agent/verify',
                [
                    'license_key' => $key,
                    'domain' => $host,
                    'agent_version' => self::VERSION,
                    'agent_kind' => defined('UP_WP_PLUGIN_VERSION') ? 'wordpress' : 'php-thin',
                    'blocked_ips_version' => (int) ($staleRules['blocked_ips_version'] ?? 0),
                    'intel_version' => (int) ($staleRules['intel_version'] ?? 0),
                ],
                5
            );

            if ($payload === null) {
                return $staleRules ?? [];
            }

            $response = @json_decode($payload, true);
            if (! is_array($response)) {
                return $staleRules ?? [];
            }

            // The two licence states that stand the agent down, and the full
            // list of them. `quota_exceeded` used to be here: an account 20%
            // over its allowance had its ruleset replaced with a marker and
            // stopped being protected, which turned a billing event into a
            // security one. The platform no longer emits it, and if some old
            // deployment still answers with it, it now falls through to the
            // clause below and the last good policy is kept.
            //
            // Nothing may be added to this list without the same question being
            // asked of it: an unrecognised status is a control plane this agent
            // does not understand, and the answer to that is never to stop
            // protecting the site.
            $status = $response['status'] ?? '';
            if ($status === 'expired' || $status === 'outdated') {
                if (! is_dir($cacheDir)) {
                    @mkdir($cacheDir, 0700, true);
                }
                $jsonRules = json_encode(['_status' => $status]);
                @file_put_contents($cacheFile, $jsonRules, LOCK_EX);
                @chmod($cacheFile, 0600);
                @file_put_contents($cacheMac, hash_hmac('sha256', $jsonRules, $key), LOCK_EX);
                @chmod($cacheMac, 0600);

                return [];
            }

            // Anything else — an unknown status, an empty body, a success with
            // no payload — leaves the cache alone and keeps enforcing whatever
            // was last known good.
            if (empty($response['payload']) || empty($response['encrypted'])) {
                return $staleRules ?? [];
            }

            $decoded = base64_decode($response['payload']);
            if ($decoded === false || strlen($decoded) < 49) {
                return $staleRules ?? [];
            }

            $iv = substr($decoded, 0, 16);
            $hmac = substr($decoded, -32);
            $ciphertext = substr($decoded, 16, -32);

            $encKey = hash('sha256', $key, true);
            $macKey = hash('sha256', $key.':hmac', true);
            $expectedHmac = hash_hmac('sha256', $iv.$ciphertext, $macKey, true);

            if (! hash_equals($expectedHmac, $hmac)) {
                return $staleRules ?? [];
            }

            $plain = @openssl_decrypt($ciphertext, 'aes-256-cbc', $encKey, OPENSSL_RAW_DATA, $iv);
            if ($plain === false) {
                return $staleRules ?? [];
            }

            $rules = @json_decode($plain, true);
            if (! is_array($rules)) {
                return $staleRules ?? [];
            }

            $rules = self::sanitizeRules($rules);

            if (! is_dir($cacheDir)) {
                @mkdir($cacheDir, 0700, true);
            }
            $jsonRules = json_encode($rules);
            @file_put_contents($cacheFile, $jsonRules, LOCK_EX);
            @chmod($cacheFile, 0600);
            // Write HMAC sidecar for integrity verification on next read
            @file_put_contents($cacheMac, hash_hmac('sha256', $jsonRules, $key), LOCK_EX);
            @chmod($cacheMac, 0600);

            return $rules;
        }

        private static function syncTtl(string $key, string $host): int
        {
            return self::CACHE_TTL - 2 + (hexdec(substr(hash('sha256', $key.$host), 0, 2)) % 5);
        }

        /**
         * Sanitize rules to prevent injection via cloak_html or any
         * HTML-bearing field. Strips <script> tags, event handlers, and
         * dangerous URI schemes.
         */
        private static function sanitizeRules(array $rules): array
        {
            $htmlFields = ['cloak_html'];
            foreach ($htmlFields as $field) {
                if (isset($rules[$field]) && is_string($rules[$field])) {
                    $rules[$field] = self::sanitizeHtml($rules[$field]);
                }
            }

            return $rules;
        }

        /**
         * Strip dangerous content from HTML strings:
         * - <script> tags and their content
         * - on* event handler attributes
         * - javascript: / data: URI schemes in href/src/action
         */
        private static function sanitizeHtml(string $html): string
        {
            // Remove <script>...</script> blocks (including multiline)
            $html = preg_replace('#<script\b[^>]*>.*?</script>#si', '', $html);
            // Remove standalone <script> tags (unclosed)
            $html = preg_replace('#<script\b[^>]*>#si', '', $html);
            // Remove on* event handlers (onclick, onerror, onload, etc.)
            $html = preg_replace('#\s+on[a-z]+\s*=\s*(["\']).*?\1#si', '', $html);
            $html = preg_replace('#\s+on[a-z]+\s*=\s*[^\s>]+#si', '', $html);
            // Remove javascript: and data: URI schemes
            $html = preg_replace('#(href|src|action)\s*=\s*(["\'])\s*(javascript|data)\s*:.*?\2#si', '$1=$2#$2', $html);

            return $html;
        }

        /**
         * Enforce the decoded ruleset against the current request.
         */
        private static function enforce(array $rules, string $path, bool $isCurlSafe): void
        {
            $ip = self::clientIp();
            $rawUa = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
            if (strlen($rawUa) > self::MAX_UA_LENGTH) {
                $rawUa = substr($rawUa, 0, self::MAX_UA_LENGTH);
            }
            $ua = strtolower($rawUa);
            $ref = strtolower((string) ($_SERVER['HTTP_REFERER'] ?? ''));

            // Resolve IP intelligence: country + ISP/org via API
            // Check geo headers first (fast path if CDN provides it)
            $country = self::geoCountry($ip);
            $org = null;

            // Always resolve via API to get country (if missing) and org (for ISP blocking)
            $intel = self::ipIntel($ip);
            if ($country === null && $intel !== null) {
                $country = ($intel['country'] ?? null) ?: null;
                if ($country === 'XX') {
                    $country = null;
                }
            }
            $org = $intel['org'] ?? null;

            $ctx = [
                'ip' => $ip,
                'ua' => $rawUa,
                'method' => $_SERVER['REQUEST_METHOD'] ?? 'GET',
                'host' => $_SERVER['HTTP_HOST'] ?? '',
                'path' => $path,
                'country' => $country,
                'isp' => $org,
                'asn' => $intel['asn'] ?? null,
            ];

            // Initialize log buffer
            self::$logBuffer = [];
            register_shutdown_function([self::class, 'flushLogs']);

            // --- Honeypot trap ---
            // Both paths, for one release. `aura-trap` is a leftover from the
            // product's previous name and the compiled engine never used it, so
            // a site that migrated between the two planted one and watched the
            // other and the trap quietly stopped working. Crawlers already in
            // flight against the old path are still worth catching, so it stays
            // matched even though nothing plants it any more.
            if ($path === '/.well-known/relintio-trap' || $path === '/.well-known/aura-trap') {
                self::logEvent('BLOCK', 'Honeypot Trap', 'honeypot', $ctx);
                self::block('Automated behavior detected.', 'Honeypot Trap', $rules);
            }

            // --- Passport check (challenge flow) ---
            // --- Passport check (challenge flow) ---
            // Signed, self-expiring, and bound to the client that earned it.
            $presented = $_COOKIE['relintio_passport'] ?? null;

            if (is_string($presented) && $presented !== '' && self::verifySignedPassport($presented) !== null) {
                self::logEvent('ALLOW', 'Passport', null, $ctx);

                return;
            }

            // --- Token exchange (up_token → relintio_passport cookie) ---
            $getParams = [];
            parse_str($_SERVER['QUERY_STRING'] ?? '', $getParams);
            if (isset($getParams['up_token'])) {
                $payload = self::verifySignedPassport((string) $getParams['up_token']);

                if ($payload === null) {
                    // The only way to hold a valid token is to have just passed
                    // the challenge, so an invalid one is a block.
                    self::block('Invalid verification token.', 'Token Exchange Failed', $rules);
                }

                $ttl = self::clampPassportTtl($payload['ttl'] ?? null);
                $secure = (! empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                    || ($_SERVER['SERVER_PORT'] ?? null) == 443;

                setcookie('relintio_passport', self::mintPassport($ttl), [
                    'expires' => time() + $ttl, 'path' => '/',
                    'secure' => $secure, 'httponly' => true, 'samesite' => 'Lax',
                ]);
                self::logEvent('ALLOW', 'Token Exchange', null, $ctx);
                // Rebuilt from $_SERVER rather than $uri: that variable is a local in
                // protect() and is not in scope here, so this header went out empty.
                // The reload still worked — the cookie set above short-circuits it —
                // but at the cost of a wasted round trip with ?up_token= still on the
                // URL, which is exactly the thing this redirect exists to strip.
                header('Location: '.strtok((string) ($_SERVER['REQUEST_URI'] ?? '/'), '?'));
                exit;
            }

            // --- Whitelist IPs ---
            $whitelistIps = $rules['whitelist_ips'] ?? [];
            if (is_array($whitelistIps) && in_array($ip, $whitelistIps, true)) {
                self::logEvent('ALLOW', 'Whitelisted IP', null, $ctx);

                return;
            }

            // --- SEO Safety: handle search engine crawlers ---
            if (! empty($rules['seo_safety_enabled'])) {
                // SEO safety ON: allow verified crawlers through
                if (self::isVerifiedCrawler($ip, $ua)) {
                    self::logEvent('ALLOW', 'SEO Safety ('.self::crawlerLabel($ua).')', null, $ctx);

                    return;
                }
                // Social preview bots (Slack, Discord, Telegram, WhatsApp) use cloud
                // infra without consistent rDNS — allow by UA match when SEO is ON.
                if (self::isKnownSocialPreviewBot($ua)) {
                    self::logEvent('ALLOW', 'SEO Safety ('.self::crawlerLabel($ua).')', null, $ctx);

                    return;
                }
            } else {
                // SEO safety OFF: ALL bots are denied.
                // Verified real crawlers → soft block (no ban). Fakes → hard block (ban).
                $crawlerUas = ['googlebot', 'bingbot', 'yandex', 'baiduspider', 'duckduckbot', 'slurp', 'applebot', 'facebookexternalhit', 'twitterbot', 'linkedinbot', 'pinterestbot'];
                foreach ($crawlerUas as $bot) {
                    if (str_contains($ua, $bot)) {
                        if (self::isVerifiedCrawler($ip, $ua)) {
                            // Real crawler — soft block (no ban, just 403)
                            self::logEvent('BLOCK', 'SEO Disabled — Verified Crawler: '.$bot, 'seo_disabled_crawler', $ctx);
                            self::respondSoftBlock('Search engine access is currently disabled on this site.', 'SEO Disabled', $rules);
                        }
                        // Fake crawler — hard block + ban
                        self::logEvent('BLOCK', 'Fake Crawler: '.$bot, 'fake_crawler', $ctx);
                        self::block('Access denied', 'Fake Crawler Detected', $rules);
                    }
                }
            }

            // --- L1: Global IP Blocklist ---
            $globalBlocked = $rules['global_blocked_ips'] ?? [];
            if (is_array($globalBlocked) && in_array($ip, $globalBlocked, true)) {
                self::logEvent('BLOCK', 'Global Blocklist', 'global_blocklist', $ctx);
                self::block('Access denied', 'Global Blocklist', $rules);
            }

            // --- L2: Geo Firewall (whitelist/blacklist mode) ---
            // Geo blocks use soft-block: IP is NOT auto-banned.
            // Real humans can retry with VPN or request whitelist.
            $blockGeo = $rules['block_geo'] ?? [];
            if (is_array($blockGeo) && ! empty($blockGeo) && $country) {
                $geoMode = $rules['geo_mode'] ?? 'blacklist';
                $inList = in_array(strtoupper($country), array_map('strtoupper', $blockGeo), true);
                $shouldBlock = ($geoMode === 'whitelist') ? ! $inList : $inList;
                if ($shouldBlock) {
                    self::logEvent('BLOCK', 'Geo Firewall', 'geo_soft', $ctx);
                    self::respondGeoBlock();
                }
            }

            // --- L2.5: CIDR Infrastructure Blocking ---
            $blockedCidrs = $rules['blocked_cidrs'] ?? [];
            if (is_array($blockedCidrs) && ! empty($blockedCidrs)) {
                foreach ($blockedCidrs as $cidr) {
                    if (is_string($cidr) && $cidr !== '' && self::cidrMatch($ip, $cidr)) {
                        self::logEvent('BLOCK', 'Blocked CIDR', 'blocked_cidr', $ctx);
                        self::block('IP in blocked infrastructure range.', 'Blocked CIDR', $rules);
                    }
                }
            }

            // --- L2.7: Honeypot Header Detection ---
            $honeypotHeaders = $rules['honeypot_headers'] ?? [];
            if (is_array($honeypotHeaders) && ! empty($honeypotHeaders)) {
                foreach ($honeypotHeaders as $header) {
                    $phpKey = 'HTTP_'.strtoupper(str_replace('-', '_', (string) $header));
                    if (isset($_SERVER[$phpKey]) && $_SERVER[$phpKey] !== '') {
                        self::logEvent('BLOCK', 'Honeypot Header', 'honeypot_header', $ctx);
                        self::block('Scanner signature detected in request headers.', 'Honeypot Header', $rules);
                    }
                }
            }

            // --- L3: VPN/Proxy Detection ---
            if (! empty($rules['block_vpn'])) {
                // Check proxy domains via rDNS
                $proxyDomains = $rules['proxy_domains'] ?? [];
                if (is_array($proxyDomains) && ! empty($proxyDomains)) {
                    $rdns = strtolower((string) @gethostbyaddr($ip));
                    if ($rdns && $rdns !== $ip) {
                        foreach ($proxyDomains as $domain) {
                            $domain = strtolower(trim((string) $domain));
                            if ($domain !== '' && str_contains($rdns, $domain)) {
                                self::logEvent('BLOCK', 'VPN/Proxy', 'vpn_proxy', $ctx);
                                self::block('VPN/Proxy detected', 'VPN Shield', $rules);
                            }
                        }
                    }
                }
            }

            // --- L4: Scanner UA Signatures ---
            if (! $isCurlSafe) {
                $scannerUas = $rules['scanner_uas'] ?? [];
                if (is_array($scannerUas)) {
                    foreach ($scannerUas as $pattern) {
                        $pattern = strtolower(trim((string) $pattern));
                        if ($pattern !== '' && str_contains($ua, $pattern)) {
                            self::logEvent('BLOCK', 'Scanner UA', 'scanner_ua', $ctx);
                            self::block('Access denied', 'Scanner Detected', $rules);
                        }
                    }
                }

                // --- L4b: Bot UA Regex ---
                $botRegex = $rules['bot_ua_regex'] ?? '';
                if (is_string($botRegex) && $botRegex !== '') {
                    $pattern = @preg_match($botRegex, '') !== false
                        ? $botRegex
                        : '/'.str_replace('/', '\\/', $botRegex).'/i';
                    if (@preg_match($pattern, $rawUa) === 1) {
                        self::logEvent('BLOCK', 'Bot UA Regex', 'bot_regex', $ctx);
                        self::block('Access denied', 'Bot Detected', $rules);
                    }
                }
            }

            // Provider and ASN labels are analysis metadata only. Organization
            // names and reverse DNS are not authoritative enough to hard-block.
            // Exact infrastructure enforcement is performed through blocked CIDRs.

            // --- L6: Banned Referrers ---
            $bannedReferrers = $rules['banned_referrers'] ?? [];
            if (is_array($bannedReferrers) && $ref !== '') {
                foreach ($bannedReferrers as $badRef) {
                    $badRef = strtolower(trim((string) $badRef));
                    if ($badRef !== '' && str_contains($ref, $badRef)) {
                        self::logEvent('BLOCK', 'Bad Referrer', 'bad_referrer', $ctx);
                        self::block('Access denied', 'Bad Referrer', $rules);
                    }
                }
            }

            // --- L6.5: Custom WAF Rules ---
            $customWaf = $rules['custom_waf_rules'] ?? [];
            if (is_array($customWaf) && ! empty($customWaf)) {
                $wafResult = self::evaluateCustomWafRules($customWaf, $ctx, self::getAllHeaders());
                if ($wafResult !== null) {
                    $action = $wafResult['action'] ?? 'block';
                    if ($action === 'block') {
                        self::logEvent('BLOCK', 'Custom WAF: '.$wafResult['type'], 'custom_waf', $ctx);
                        self::block('Access denied', 'Custom WAF Rule', $rules);
                    } elseif ($action === 'challenge') {
                        self::logEvent('CHALLENGE', 'Custom WAF: '.$wafResult['type'], 'custom_waf', $ctx);
                        self::respondChallenge();
                    } elseif ($action === 'log') {
                        self::logEvent('ALLOW', 'Custom WAF (log-only): '.$wafResult['type'], 'custom_waf_log', $ctx);
                    }
                }
            }

            if (! $isCurlSafe) {
                // --- L7: Sensitivity-adjusted thresholds ---
                // Instead of blanket-challenging all traffic, sensitivity
                // lowers the scoring thresholds so the engine is stricter.
                $sensitivity = $rules['sensitivity'] ?? 'medium';
                $thresholds = self::THRESHOLDS;
                if ($sensitivity === 'high') {
                    $thresholds = ['ALLOW' => 0, 'SLOW' => 20, 'CHALLENGE' => 40, 'DECOY' => 60, 'BLOCK' => 75];
                } elseif ($sensitivity === 'paranoid') {
                    $thresholds = ['ALLOW' => 0, 'SLOW' => 10, 'CHALLENGE' => 25, 'DECOY' => 50, 'BLOCK' => 65];
                }

                // --- Deep Scan: Additive Scoring Engine ---
                [$score, $scoreReasons] = self::scoreRequest($ip, $rawUa, $_SERVER['REQUEST_METHOD'] ?? 'GET', $path);
                $ctx['risk_score'] = $score;

                if ($score >= $thresholds['BLOCK']) {
                    self::logEvent('BLOCK', 'High Risk Score ('.$score.'): '.implode(', ', $scoreReasons), 'high_risk_score', $ctx);
                    self::block('Access denied', 'Risk Assessment', $rules);
                }
                if ($score >= $thresholds['DECOY']) {
                    self::logEvent('DECOY', 'Decoy Score ('.$score.'): '.implode(', ', $scoreReasons), 'decoy', $ctx);
                    self::respondDecoy($rules);
                }
                if ($score >= $thresholds['CHALLENGE']) {
                    self::logEvent('CHALLENGE', 'Challenge Score ('.$score.'): '.implode(', ', $scoreReasons), 'challenge_score', $ctx);
                    self::respondChallenge();
                }
                if ($score >= $thresholds['SLOW']) {
                    self::logEvent('SLOW', 'Slow Score ('.$score.'): '.implode(', ', $scoreReasons), 'slow', $ctx);
                    self::respondSlow();
                    // continues to allow after delay
                }
            }

            // --- Obsidian Layer (full client-side injection) ---
            if (! empty($rules['obsidian_active'])) {
                // Security headers
                if (! empty($rules['obsidian_headers'])) {
                    header('X-Content-Type-Options: nosniff');
                    header('X-Frame-Options: SAMEORIGIN');
                    header('X-XSS-Protection: 1; mode=block');
                }

                // Build client-side injection payload
                $injection = self::buildObsidianInjection($rules);
                if ($injection !== '') {
                    ob_start(static function (string $buffer) use ($injection): string {
                        // Skip compressed output
                        $headers = headers_list();
                        foreach ($headers as $h) {
                            if (stripos($h, 'content-encoding:') === 0 && stripos($h, 'identity') === false) {
                                return $buffer;
                            }
                        }
                        // Only inject into HTML responses
                        $isHtml = false;
                        foreach ($headers as $h) {
                            if (stripos($h, 'content-type:') === 0 && stripos($h, 'text/html') !== false) {
                                $isHtml = true;
                                break;
                            }
                        }
                        if (! $isHtml && stripos($buffer, '<html') === false) {
                            return $buffer;
                        }
                        $pos = stripos($buffer, '</body>');
                        if ($pos !== false) {
                            return substr($buffer, 0, $pos).$injection.substr($buffer, $pos);
                        }

                        return $buffer.$injection;
                    });
                }
            }

            // Sampled — see logEvent(), which gates every ALLOW rather than
            // this one call site. Logging clean traffic in full here is what
            // made the same plan worth fifty to a hundred times more on one
            // runtime than another: the quota counts reported events, and this
            // plugin reported all of them while the engine reported one in a
            // hundred.
            self::logEvent('ALLOW', 'Clean Traffic', null, $ctx);
        }

        /**
         * Build the Obsidian client-side injection payload (honeypot + JS guards).
         * Mirrors the Node obsidian.js module for feature parity.
         */
        public static function buildObsidianInjection(array $rules): string
        {
            $parts = [];

            // Invisible honeypot link — bots that follow it are auto-blocked
            if (! empty($rules['obsidian_active'])) {
                $parts[] = '<a href="/.well-known/relintio-trap" style="position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none" tabindex="-1" aria-hidden="true">&nbsp;</a>';
            }

            // Client-side JS guards
            $js = '';
            if (! empty($rules['guard_rightclick'])) {
                $js .= "document.addEventListener('contextmenu',function(e){e.preventDefault();});";
            }
            if (! empty($rules['guard_devtools'])) {
                $js .= "document.onkeydown=function(e){if(e.keyCode==123||(e.ctrlKey&&e.shiftKey&&e.keyCode=='I'.charCodeAt(0))||(e.ctrlKey&&e.shiftKey&&e.keyCode=='J'.charCodeAt(0))||(e.ctrlKey&&e.keyCode=='U'.charCodeAt(0)))return false;};";
            }
            if (! empty($rules['guard_copy'])) {
                $js .= "document.addEventListener('copy',function(e){try{var t=(e.clipboardData||window.clipboardData);if(!t)return;var s=window.getSelection?String(window.getSelection()):'';if(!s)return;t.setData('text/plain',s+'\\n\\n[Protected by Aura]');e.preventDefault();}catch(_e){}});";
            }

            $mode = ($rules['obsidian_mode'] ?? 'compat') === 'aggressive' ? 'aggressive' : 'compat';

            if (! empty($rules['obsidian_text']) && $mode === 'aggressive') {
                $js .= "(function(){function s(n){if(n.nodeType===3){n.nodeValue=n.nodeValue.split('').join('\\u200C');}else if(n.nodeType===1&&n.tagName!=='SCRIPT'&&n.tagName!=='STYLE'){for(var i=0;i<n.childNodes.length;i++){s(n.childNodes[i]);}}};window.addEventListener('load',function(){try{s(document.body);}catch(_e){}},{once:true});})();";
            }

            if (! empty($rules['obsidian_css'])) {
                if ($mode === 'aggressive') {
                    $js .= "(function(){function run(){try{var n=['ax-99','bz-22','c-al'];var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}window.addEventListener('load',function(){setTimeout(run,50);},{once:true});})();";
                } else {
                    $js .= "(function(){function run(){try{var roots=['#app','#__next','[data-reactroot]'];for(var i=0;i<roots.length;i++){if(document.querySelector(roots[i]))return;}var n=['ax-99','bz-22','c-al'];var all=document.querySelectorAll('*');for(var j=0;j<all.length;j++){all[j].classList.add(n[Math.floor(Math.random()*n.length)]);}}catch(_e){}}if('requestIdleCallback' in window){requestIdleCallback(run,{timeout:1200});}else{window.addEventListener('load',function(){setTimeout(run,250);});}})();";
                }
            }

            if ($js !== '') {
                $parts[] = '<script id="aura-obsidian">(function(){try{'.$js.'}catch(_e){}})();</script>';
            }

            return implode('', $parts);
        }

        /**
         * Verify crawler via forward-confirmed rDNS.
         */
        private static function isVerifiedCrawler(string $ip, string $ua): bool
        {
            // Quick UA check first
            $crawlerUas = ['googlebot', 'bingbot', 'yandex', 'baiduspider', 'duckduckbot', 'slurp', 'applebot', 'facebookexternalhit', 'twitterbot', 'linkedinbot', 'pinterestbot'];
            $isCrawlerUa = false;
            foreach ($crawlerUas as $bot) {
                if (str_contains($ua, $bot)) {
                    $isCrawlerUa = true;
                    break;
                }
            }
            if (! $isCrawlerUa) {
                return false;
            }

            // Forward-confirmed rDNS
            $rdns = strtolower((string) @gethostbyaddr($ip));
            if (! $rdns || $rdns === $ip) {
                return false;
            }

            $forwardIps = array_map('strval', @gethostbynamel($rdns) ?: []);
            if (! in_array($ip, $forwardIps, true)) {
                return false;
            }

            foreach (self::SEO_HOSTS as $host) {
                if (str_ends_with($rdns, '.'.$host) || $rdns === $host) {
                    return true;
                }
            }

            return false;
        }

        /**
         * Social preview bots that use cloud infra without consistent rDNS.
         * These only fetch page metadata (OG tags) for link unfurling — low risk.
         * Allowed by UA match alone when SEO safety is enabled.
         */
        private static function isKnownSocialPreviewBot(string $ua): bool
        {
            $socialTokens = ['slackbot', 'slack-imgproxy', 'discordbot', 'telegrambot', 'whatsapp'];
            foreach ($socialTokens as $t) {
                if (str_contains($ua, $t)) {
                    return true;
                }
            }

            return false;
        }

        /**
         * Human-readable label for the detected crawler.
         */
        private static function crawlerLabel(string $ua): string
        {
            return match (true) {
                str_contains($ua, 'googlebot') || str_contains($ua, 'adsbot-google') => 'Google',
                str_contains($ua, 'bingbot') || str_contains($ua, 'msnbot') => 'Bing',
                str_contains($ua, 'yandex') => 'Yandex',
                str_contains($ua, 'baiduspider') => 'Baidu',
                str_contains($ua, 'duckduckbot') => 'DuckDuckGo',
                str_contains($ua, 'applebot') => 'Applebot',
                str_contains($ua, 'facebookexternalhit') || str_contains($ua, 'facebookcatalog') || str_contains($ua, 'meta-externalagent') => 'Facebook',
                str_contains($ua, 'twitterbot') => 'Twitter/X',
                str_contains($ua, 'linkedinbot') => 'LinkedIn',
                str_contains($ua, 'pinterest') => 'Pinterest',
                str_contains($ua, 'slackbot') || str_contains($ua, 'slack-imgproxy') => 'Slack',
                str_contains($ua, 'discordbot') => 'Discord',
                str_contains($ua, 'telegrambot') => 'Telegram',
                str_contains($ua, 'whatsapp') => 'WhatsApp',
                default => 'SEO Crawler',
            };
        }

        // =======================================================
        // Additive scoring engine (ported from OG UltimateProtector)
        // =======================================================

        /**
         * Score the current request by stacking weighted signals.
         * Returns [int $score, string[] $reasons].
         */
        private static function scoreRequest(string $ip, string $ua, string $method, string $path): array
        {
            $score = 0;
            $reasons = [];

            // Token-bucket rate limit check
            $mult = self::routeMultiplier($path);
            $rl = self::consumeToken($ip, $mult);
            if ($rl['exceeded']) {
                $score += 35;
                $reasons[] = 'rate_burst';
            }

            // UA quality signals
            if ($ua === '') {
                $score += 50;
                $reasons[] = 'ua_empty';
            } elseif (strlen($ua) < 10) {
                $score += 25;
                $reasons[] = 'ua_too_short';
            }

            // Missing Accept-Language
            $acceptLang = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '';
            if (empty($acceptLang)) {
                $score += 20;
                $reasons[] = 'no_accept_language';
            }

            // Missing or generic Accept header
            $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
            if (empty($accept) || $accept === '*/*') {
                $score += 15;
                $reasons[] = 'generic_accept';
            }

            // Connection: close (HTTP/1.0 bot signal)
            $conn = $_SERVER['HTTP_CONNECTION'] ?? '';
            if (strtolower($conn) === 'close') {
                $score += 10;
                $reasons[] = 'conn_close';
            }

            // POST with no Referer (programmatic submission)
            if ($method === 'POST' && empty($_SERVER['HTTP_REFERER'])) {
                $score += 15;
                $reasons[] = 'post_no_referer';
            }

            // Scanner keyword match in UA (soft signal via scoring, not hard block)
            $scannerKeywords = self::$lastRules['scanner_keywords'] ?? [];
            if (is_array($scannerKeywords) && ! empty($scannerKeywords) && $ua !== '') {
                $uaLower = strtolower($ua);
                foreach ($scannerKeywords as $kw) {
                    $kw = strtolower(trim((string) $kw));
                    if ($kw !== '' && str_contains($uaLower, $kw)) {
                        $score += 15;
                        $reasons[] = 'scanner_keyword';
                        break;
                    }
                }
            }

            return [max(0, min(100, $score)), $reasons];
        }

        private static function getAllHeaders(): array
        {
            if (function_exists('getallheaders')) {
                $headers = getallheaders();
                if ($headers !== false) {
                    return $headers;
                }
            }
            $headers = [];
            foreach ($_SERVER as $name => $value) {
                if (substr($name, 0, 5) === 'HTTP_') {
                    $headers[str_replace(' ', '-', ucwords(strtolower(str_replace('_', ' ', substr($name, 5)))))] = $value;
                }
            }

            return $headers;
        }

        private static function evaluateCustomWafRules(array $wafRules, array $ctx, array $headers): ?array
        {
            foreach ($wafRules as $rule) {
                if (! is_array($rule)) {
                    continue;
                }
                $type = $rule['type'] ?? '';
                $value = $rule['value'] ?? '';
                $action = $rule['action'] ?? 'block';
                if ($type === '' || $value === '') {
                    continue;
                }

                if ($type === 'ip_block') {
                    if (str_contains($value, '/')) {
                        if (self::cidrMatch($ctx['ip'], $value)) {
                            return ['type' => $type, 'value' => $value, 'action' => $action];
                        }
                    } elseif ($ctx['ip'] === $value) {
                        return ['type' => $type, 'value' => $value, 'action' => $action];
                    }
                } elseif ($type === 'path_block') {
                    $pattern = $value;
                    if (! str_starts_with($pattern, '/') && ! str_starts_with($pattern, '#') && ! str_starts_with($pattern, '~')) {
                        $pattern = '/'.preg_quote($pattern, '/').'/i';
                    }
                    if (@preg_match($pattern, $ctx['path'])) {
                        return ['type' => $type, 'value' => $value, 'action' => $action];
                    }
                } elseif ($type === 'header_match') {
                    $colonIdx = strpos($value, ':');
                    if ($colonIdx === false) {
                        // Check if header exists
                        $search = strtolower(trim($value));
                        foreach ($headers as $k => $v) {
                            if (strtolower($k) === $search) {
                                return ['type' => $type, 'value' => $value, 'action' => $action];
                            }
                        }
                    } else {
                        $headerName = strtolower(trim(substr($value, 0, $colonIdx)));
                        $headerVal = strtolower(trim(substr($value, $colonIdx + 1)));
                        foreach ($headers as $k => $v) {
                            if (strtolower($k) === $headerName) {
                                if (str_contains(strtolower($v), $headerVal)) {
                                    return ['type' => $type, 'value' => $value, 'action' => $action];
                                }
                            }
                        }
                    }
                } elseif ($type === 'ua_block') {
                    if ($ctx['ua'] !== '' && str_contains(strtolower($ctx['ua']), strtolower($value))) {
                        return ['type' => $type, 'value' => $value, 'action' => $action];
                    }
                }
            }

            return null;
        }

        /**
         * Get the rate-limit multiplier for a given route.
         */
        private static function routeMultiplier(string $path): float
        {
            foreach (self::RL_ROUTE_MULTIPLIERS as $rx => $m) {
                if (preg_match("#{$rx}#i", $path)) {
                    return $m;
                }
            }

            return 1.0;
        }

        /**
         * Token-bucket rate limiter per IP (file-based state).
         */
        private static function consumeToken(string $ip, float $mult): array
        {
            $dir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio'.DIRECTORY_SEPARATOR.'rl';
            if (! is_dir($dir)) {
                @mkdir($dir, 0700, true);
            }
            $fn = $dir.DIRECTORY_SEPARATOR.md5($ip).'.json';

            $now = microtime(true);
            $data = @json_decode((string) @file_get_contents($fn), true);
            if (! is_array($data) || ! isset($data['ts'])) {
                $data = ['ts' => $now, 'tokens' => self::RL_BURST];
            }

            $elapsed = $now - (float) $data['ts'];
            $added = $elapsed * self::RL_RATE_PER_SEC * $mult;
            $data['tokens'] = min(self::RL_BURST * $mult, (float) $data['tokens'] + $added);
            $data['ts'] = $now;

            $exceeded = false;
            if ($data['tokens'] >= 1) {
                $data['tokens']--;
            } else {
                $exceeded = true;
            }

            @file_put_contents($fn, json_encode($data), LOCK_EX);

            return ['exceeded' => $exceeded];
        }

        /**
         * Artificial delay for SLOW tier (punishes automated scanners).
         */
        private static function respondSlow(): void
        {
            usleep(2_000_000);
        }

        /**
         * Serve decoy content (maintenance page) for mid-range risk scores.
         */
        private static function respondDecoy(array $rules): void
        {
            http_response_code(200);
            if (! empty($rules['cloak_html'])) {
                echo $rules['cloak_html'];
            } else {
                echo self::DECOY_HTML;
            }
            exit;
        }

        /**
         * Redirect to challenge page via opaque token.
         */
        private static function respondChallenge(): void
        {
            $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
            $currentUrl = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' ? 'https' : 'http')
                .'://'.($_SERVER['HTTP_HOST'] ?? '').strtok($uri, '?');
            $token = null;
            $challengeUrl = null;
            try {
                $resp = self::httpPost(
                    rtrim(self::$apiUrl, '/').'/agent/challenge/init',
                    ['license_key' => self::$licenseKey, 'return_url' => $currentUrl],
                    2
                );
                if ($resp) {
                    $json = @json_decode($resp, true);

                    // The licence has the challenge turned off, or the plan
                    // does not include it. That is a policy answer, not a
                    // failure, and it carries what to do instead. Without this
                    // branch the agent falls through to the block below, which
                    // is right for the `block` fallback and exactly wrong for a
                    // customer who switched the challenge off to stop bouncing
                    // real visitors.
                    if (is_array($json) && ($json['status'] ?? null) === 'challenge_disabled') {
                        if (($json['fallback'] ?? 'block') === 'allow') {
                            return;
                        }

                        self::block('Suspicious activity detected.', 'Challenge Disabled');
                        exit;
                    }

                    if (is_array($json) && ($json['status'] ?? null) === 'success' && ! empty($json['token'])) {
                        $token = $json['token'];
                        $challengeUrl = is_string($json['challenge_url'] ?? null) ? $json['challenge_url'] : null;
                    }
                }
            } catch (Throwable $e) {
            }

            if ($token) {
                $location = $challengeUrl ?: self::platformWebUrl(self::$apiUrl).'/security-check?'.http_build_query(['token' => $token]);
                header('Location: '.$location);
            } else {
                // Fallback: block page instead of leaking license key
                self::block('Verification required. Please try again.', 'Challenge Unavailable');
            }
            exit;
        }

        private static function platformWebUrl(string $apiUrl): string
        {
            $parts = parse_url($apiUrl);
            if (! is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
                return rtrim($apiUrl, '/');
            }

            $host = preg_replace('/^api\./i', '', (string) $parts['host']) ?: (string) $parts['host'];
            $port = isset($parts['port']) ? ':'.(int) $parts['port'] : '';

            return strtolower((string) $parts['scheme']).'://'.$host.$port;
        }

        /**
         * Decide whether this ALLOW is one of the ones that gets reported.
         *
         * One gate for every allowed request, rather than one per call site:
         * the whitelist, SEO-safety, passport and log-only-WAF paths are all
         * requests this agent allowed, and the meter multiplies each reported
         * ALLOW back up by ALLOW_SAMPLE_RATE regardless of which branch emitted
         * it. Sampling one of them and not the others reintroduces the same
         * defect at a smaller scale.
         */
        private static function sampleAllow(): bool
        {
            return mt_rand() / mt_getrandmax() <= self::ALLOW_SAMPLE_RATE;
        }

        /**
         * Log an event for telemetry.
         *
         * ALLOW is sampled. BLOCK, CHALLENGE, DECOY and SLOW are reported in
         * full: they are the security record, and the platform counts them at
         * face value.
         */
        private static function logEvent(string $action, string $reason, ?string $ruleId, array $ctx): void
        {
            if (self::$logBuffer === null) {
                return;
            }
            if ($action === 'ALLOW' && ! self::sampleAllow()) {
                return;
            }
            self::$logBuffer[] = [
                'action' => $action,
                'reason' => $reason,
                'rule_id' => $ruleId,
                'ip' => $ctx['ip'] ?? '',
                'ua' => $ctx['ua'] ?? '',
                'method' => $ctx['method'] ?? '',
                'host' => $ctx['host'] ?? '',
                'path' => $ctx['path'] ?? '',
                'country' => $ctx['country'] ?? '',
                'risk_score' => $ctx['risk_score'] ?? 0,
                'isp' => $ctx['isp'] ?? null,
                'asn' => $ctx['asn'] ?? null,
                'timestamp' => time(),
            ];
        }

        /**
         * Send a lightweight heartbeat ping to the platform (throttled to every 5 minutes).
         *
         * Uses a separate file-based throttle so the heartbeat fires even when the
         * jittered 8–12-second rule cache prevents per-request /verify calls. The platform uses this to
         * maintain a TTL-based "alive" status: if no heartbeat arrives within
         * 6 minutes, the agent is automatically considered offline.
         *
         * NON-BLOCKING: Uses CURLOPT_TIMEOUT_MS => 50 and CURLOPT_NOSIGNAL => 1
         * to guarantee the heartbeat never delays page rendering.
         */
        private static function sendHeartbeat(string $domain): void
        {
            if (empty(self::$licenseKey) || empty(self::$apiUrl)) {
                return;
            }

            $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio';
            $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.'hb_'.md5(self::$licenseKey.$domain).'.dat';

            // Throttle: only send once every HEARTBEAT_INTERVAL seconds.
            if (is_file($cacheFile) && (time() - filemtime($cacheFile)) < self::HEARTBEAT_INTERVAL) {
                return;
            }

            // Touch the throttle file immediately (before the HTTP call).
            if (! is_dir($cacheDir)) {
                @mkdir($cacheDir, 0700, true);
            }
            @file_put_contents($cacheFile, (string) time(), LOCK_EX);

            // Non-blocking POST — 50 ms hard cap, fire-and-forget.
            try {
                $url = rtrim(self::$apiUrl, '/').'/agent/heartbeat';
                $json = json_encode([
                    'license_key' => self::$licenseKey,
                    'domain' => $domain,
                    'agent_version' => self::VERSION,
                    'agent_kind' => defined('UP_WP_PLUGIN_VERSION') ? 'wordpress' : 'php-thin',
                    'timestamp' => time(),
                ], JSON_UNESCAPED_SLASHES);

                $signing = self::signingHeaders($json);

                if (function_exists('curl_init')) {
                    $ch = curl_init($url);
                    if ($ch !== false) {
                        curl_setopt_array($ch, [
                            CURLOPT_POST => true,
                            CURLOPT_POSTFIELDS => $json,
                            CURLOPT_RETURNTRANSFER => true,
                            CURLOPT_HTTPHEADER => array_merge(['Content-Type: application/json'], $signing),
                            CURLOPT_TIMEOUT_MS => 50,
                            CURLOPT_NOSIGNAL => 1,
                            CURLOPT_SSL_VERIFYPEER => true,
                            CURLOPT_FOLLOWLOCATION => false,
                        ]);
                        @curl_exec($ch);
                        curl_close($ch);
                    }
                } else {
                    // Fallback: stream with 1-second timeout (best-effort)
                    @file_get_contents($url, false, stream_context_create([
                        'http' => [
                            'method' => 'POST',
                            'header' => "Content-Type: application/json\r\n".implode("\r\n", $signing)."\r\n",
                            'content' => $json,
                            'timeout' => 1,
                            'ignore_errors' => true,
                        ],
                        'ssl' => ['verify_peer' => true],
                    ]));
                }
            } catch (Throwable $e) {
                // Heartbeat is best-effort; never block page rendering.
            }
        }

        /**
         * Flush accumulated log events to the API (shutdown hook).
         * The API expects one event per POST with top-level fields.
         */
        public static function flushLogs(): void
        {
            if (empty(self::$logBuffer) || empty(self::$licenseKey) || empty(self::$apiUrl)) {
                return;
            }

            $batch = array_slice(self::$logBuffer, 0, self::LOG_BATCH_SIZE);
            self::$logBuffer = null; // prevent re-entry

            $logUrl = rtrim(self::$apiUrl, '/').'/agent/log';

            foreach ($batch as $event) {
                try {
                    self::httpPost($logUrl, [
                        'license_key' => self::$licenseKey,
                        'ip' => $event['ip'] ?? '',
                        'action' => $event['action'] ?? 'ALLOW',
                        'reason' => $event['reason'] ?? '',
                        'reason_code' => $event['rule_id'] ?? null,
                        'user_agent' => $event['ua'] ?? '',
                        'country' => $event['country'] ?? 'XX',
                        'method' => $event['method'] ?? '',
                        'host' => $event['host'] ?? '',
                        'path' => $event['path'] ?? '/',
                        'isp' => $event['isp'] ?? null,
                        'asn' => $event['asn'] ?? null,
                        'risk_score' => $event['risk_score'] ?? 0,
                        'agent_kind' => defined('UP_WP_PLUGIN_VERSION') ? 'wordpress' : 'php-thin',
                        'agent_version' => self::VERSION,
                    ], 2);
                } catch (Throwable $e) {
                }
            }
        }

        /**
         * Match a request path against a pattern (supports trailing wildcards).
         * e.g. "/wp-admin/*" matches "/wp-admin/options.php"
         *      "/wp-login.php" matches exactly "/wp-login.php"
         */
        private static function pathMatches(string $path, string $pattern): bool
        {
            $pattern = strtolower(trim($pattern));
            if ($pattern === '' || $pattern === '*') {
                return true;
            }

            // Strip trailing wildcard indicators for prefix matching
            if (str_ends_with($pattern, '/*')) {
                $prefix = substr($pattern, 0, -2);

                return str_starts_with($path, $prefix);
            }
            if (str_ends_with($pattern, '*')) {
                $prefix = substr($pattern, 0, -1);

                return str_starts_with($path, $prefix);
            }

            // Exact match (or prefix for directory-like paths ending with /)
            return $path === $pattern || str_starts_with($path, $pattern.'/');
        }

        /**
         * Unified HTTP POST — uses the best available transport.
         * Priority: wp_remote_post (WordPress) → cURL → file_get_contents
         *
         * @return string|null Response body or null on failure.
         */
        private static function httpPost(string $url, array $data, int $timeout = 5): ?string
        {
            $json = json_encode($data, JSON_UNESCAPED_SLASHES);
            if (! is_string($json)) {
                return null;
            }

            // Signed over $json, the exact string transmitted below by all
            // three transports. Every one of them is handed the same variable
            // rather than re-encoding the payload, because the server hashes
            // what it received: a signature over a differently-encoded copy
            // fails with nothing in any log to explain it.
            $signing = self::signingHeaders($json);

            // 1. WordPress HTTP API (handles SSL, proxy, and server quirks)
            if (function_exists('wp_remote_post')) {
                $res = wp_remote_post($url, [
                    'timeout' => $timeout,
                    'sslverify' => true,
                    'headers' => array_merge([
                        'Content-Type' => 'application/json',
                        'Accept' => 'application/json',
                    ], self::headerPairs($signing)),
                    'body' => $json,
                ]);
                if (is_wp_error($res)) {
                    return null;
                }
                $code = (int) wp_remote_retrieve_response_code($res);
                if ($code < 200 || $code >= 500) {
                    return null;
                }
                $body = wp_remote_retrieve_body($res);

                return is_string($body) && $body !== '' ? $body : null;
            }

            // 2. cURL
            if (function_exists('curl_init')) {
                $ch = curl_init($url);
                if ($ch === false) {
                    return null;
                }
                curl_setopt_array($ch, [
                    CURLOPT_POST => true,
                    CURLOPT_POSTFIELDS => $json,
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_HTTPHEADER => array_merge(['Content-Type: application/json', 'Accept: application/json'], $signing),
                    CURLOPT_TIMEOUT => $timeout,
                    CURLOPT_CONNECTTIMEOUT => $timeout,
                    CURLOPT_SSL_VERIFYPEER => true,
                    CURLOPT_FOLLOWLOCATION => false,
                ]);
                $result = curl_exec($ch);
                $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
                curl_close($ch);
                if (! is_string($result) || $result === '' || $code < 200 || $code >= 500) {
                    return null;
                }

                return $result;
            }

            // 3. file_get_contents (last resort)
            $result = @file_get_contents($url, false, stream_context_create([
                'http' => [
                    'method' => 'POST',
                    'header' => "Content-Type: application/json\r\nAccept: application/json\r\n".implode("\r\n", $signing)."\r\n",
                    'content' => $json,
                    'timeout' => $timeout,
                    'ignore_errors' => true,
                ],
                'ssl' => ['verify_peer' => true],
            ]));

            return is_string($result) && $result !== '' ? $result : null;
        }

        /**
         * Hard block — serves branded block page. IP will be auto-banned via telemetry pipeline.
         */
        private static function block(string $message, string $reason, ?array $rules = null): void
        {
            // Aura Shield: use server-provided cloak page if available
            if ($rules !== null && ! empty($rules['cloak_html'])) {
                http_response_code(200); // cloak returns 200 to confuse scanners
                echo $rules['cloak_html'];
                exit;
            }

            http_response_code(403);
            echo self::renderBrandedBlock($reason);
            exit;
        }

        /**
         * Soft block — serves branded block page but uses a non-escalating reason code.
         * IP is NOT auto-banned. Used for geo firewall and verified-crawler-when-SEO-OFF.
         */
        private static function respondSoftBlock(string $message, string $reason, ?array $rules = null): void
        {
            if ($rules !== null && ! empty($rules['cloak_html'])) {
                http_response_code(200);
                echo $rules['cloak_html'];
                exit;
            }

            http_response_code(403);
            echo self::renderBrandedBlock($reason);
            exit;
        }

        private static function respondGeoBlock(): void
        {
            http_response_code(403);
            header('Content-Type: text/html; charset=UTF-8');
            header('Cache-Control: no-store, private');
            header('X-Robots-Tag: noindex, nofollow, noarchive');

            $reference = 'RL-'.strtoupper(bin2hex(random_bytes(8)));
            $host = htmlspecialchars((string) ($_SERVER['HTTP_HOST'] ?? 'this service'), ENT_QUOTES, 'UTF-8');
            $path = htmlspecialchars((string) ($_SERVER['REQUEST_URI'] ?? '/'), ENT_QUOTES, 'UTF-8');

            echo self::renderGeoBlock($host, $path, $reference);
            exit;
        }

        private static function renderGeoBlock(string $host, string $path, string $reference): string
        {
            return <<<HTML
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow,noarchive"><title>Access unavailable</title><style>*{box-sizing:border-box}html,body{margin:0;min-height:100%;background:#f7f7f5;color:#151515}body{font-family:Arial,Helvetica,sans-serif;border-top:3px solid #f0b90b}.wrap{width:min(920px,calc(100% - 48px));margin:0 auto;padding:64px 0 80px}.brand{display:flex;align-items:center;gap:10px;margin-bottom:72px;font-size:12px;font-weight:800;letter-spacing:.14em}.mark{display:grid;place-items:center;width:26px;height:26px;background:#f0b90b;color:#151515;font-size:13px;font-weight:900}.eyebrow{margin:0 0 18px;color:#777;font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase}h1{max-width:680px;margin:0;font-size:clamp(38px,6vw,68px);line-height:1.02;letter-spacing:-.045em;font-weight:700}.lead{max-width:620px;margin:28px 0 0;color:#555;font-size:16px;line-height:1.7}.details{max-width:720px;margin-top:56px;padding-top:20px;border-top:1px solid #d8d8d3;font-family:SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:12px;line-height:1.8;color:#676767}.row{display:grid;grid-template-columns:100px minmax(0,1fr);gap:16px}.value{color:#202020;overflow-wrap:anywhere}.foot{margin-top:64px;color:#8a8a86;font-size:12px;line-height:1.6}.foot strong{color:#3a3a38}@media(max-width:600px){.wrap{width:min(100% - 32px,920px);padding-top:38px}.brand{margin-bottom:52px}.details{margin-top:42px}.row{grid-template-columns:1fr;gap:2px;margin-bottom:10px}}</style></head><body><main class="wrap"><div class="brand"><span class="mark">R</span><span>RELINTIO</span></div><p class="eyebrow">Regional access policy</p><h1>Access is unavailable from your region.</h1><p class="lead">The owner of this service has limited where it can be accessed. Your request was not classified as malicious, and no permanent block was created.</p><div class="details"><div class="row"><span>Service</span><span class="value">{$host}</span></div><div class="row"><span>Request</span><span class="value">{$path}</span></div><div class="row"><span>Reference</span><span class="value">{$reference}</span></div></div><p class="foot">If you believe this restriction is unintended, contact the service owner and include the reference above.<br><strong>Policy enforcement by Relintio.</strong></p></main></body></html>
HTML;
        }

        /**
         * Render the branded Relintio block page.
         */
        private static function renderBrandedBlock(string $reason): string
        {
            $rid = 'RAY-'.bin2hex(random_bytes(6));
            $ip = self::clientIp();
            $time = gmdate('Y-m-d\TH:i:s\Z');

            return str_replace(
                ['{{RAY_ID}}', '{{IP}}', '{{REASON}}', '{{TIME}}'],
                [htmlspecialchars($rid), htmlspecialchars($ip), htmlspecialchars($reason), $time],
                self::BRANDED_BLOCK_HTML
            );
        }

        private static function clientIp(): string
        {
            foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'] as $key) {
                $val = $_SERVER[$key] ?? null;
                if ($val) {
                    $ip = trim(explode(',', $val)[0]);
                    if (filter_var($ip, FILTER_VALIDATE_IP)) {
                        return $ip;
                    }
                }
            }

            return '0.0.0.0';
        }

        /**
         * Check if an IP address falls within a CIDR range (IPv4 + IPv6).
         */
        private static function cidrMatch(string $ip, string $cidr): bool
        {
            if (strpos($cidr, '/') === false) {
                return false;
            }
            [$subnet, $mask] = explode('/', $cidr);
            $isIpV6 = (strpos($ip, ':') !== false);
            $isSubnetV6 = (strpos($subnet, ':') !== false);
            if ($isIpV6 !== $isSubnetV6) {
                return false;
            }

            if ($isIpV6) {
                $ipBin = @inet_pton($ip);
                $subnetBin = @inet_pton($subnet);
                if ($ipBin === false || $subnetBin === false) {
                    return false;
                }
                $mask = (int) $mask;
                $len = (int) floor($mask / 8);
                if (substr($ipBin, 0, $len) !== substr($subnetBin, 0, $len)) {
                    return false;
                }
                $rem = $mask % 8;
                if ($rem > 0) {
                    return (ord($ipBin[$len]) & (0xFF << (8 - $rem))) === (ord($subnetBin[$len]) & (0xFF << (8 - $rem)));
                }

                return true;
            }

            $ipLong = ip2long($ip);
            $subnetLong = ip2long($subnet);
            if ($ipLong === false || $subnetLong === false) {
                return false;
            }
            $mask = -1 << (32 - (int) $mask);

            return ($ipLong & $mask) === ($subnetLong & $mask);
        }

        private static function geoCountry(string $ip): ?string
        {
            $headers = [
                'HTTP_CF_IPCOUNTRY',
                'HTTP_X_COUNTRY_CODE',
                'HTTP_X_AZURE_GEO_COUNTRY_PC',
                'HTTP_X_APPENGINE_COUNTRY',
                'HTTP_GEOIP_COUNTRY_CODE',
                'HTTP_X_GEO_COUNTRY',
                'HTTP_CI_GEOIP_COUNTRY_CODE',
            ];
            foreach ($headers as $h) {
                if (! empty($_SERVER[$h])) {
                    return strtoupper(substr($_SERVER[$h], 0, 2));
                }
            }
            if (function_exists('geoip_country_code_by_name')) {
                $code = @geoip_country_code_by_name($ip);

                return $code ?: null;
            }

            return null;
        }

        /**
         * Resolve IP intelligence (country + ISP/org) via the Relintio API.
         * Uses MaxMind on the server side. Results cached to disk for 24 hours.
         *
         * @return array{country:?string, org:?string}|null
         */
        private static function ipIntel(string $ip): ?array
        {
            $cacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'relintio'.DIRECTORY_SEPARATOR.'geo';
            $cacheFile = $cacheDir.DIRECTORY_SEPARATOR.md5($ip).'.json';

            // Check file cache
            if (is_file($cacheFile)) {
                $age = time() - filemtime($cacheFile);
                $cached = @file_get_contents($cacheFile);
                if ($cached !== false) {
                    $data = @json_decode($cached, true);
                    if (is_array($data)) {
                        // Successful results: 24h cache. Failed results (null): 5 min cache
                        $hasData = ! empty($data['country']) || ! empty($data['org']);
                        $ttl = $hasData ? 86400 : 300;
                        if ($age < $ttl) {
                            return $data;
                        }
                    }
                }
            }

            // Call API
            $result = ['country' => null, 'org' => null, 'asn' => null];
            try {
                $resp = self::httpPost(
                    rtrim(self::$apiUrl, '/').'/agent/geo-lookup',
                    ['license_key' => self::$licenseKey, 'ip' => $ip],
                    3
                );
                if ($resp) {
                    $json = @json_decode($resp, true);
                    if (is_array($json)) {
                        $country = $json['country'] ?? null;
                        if (is_string($country) && strlen($country) === 2 && $country !== 'XX') {
                            $result['country'] = strtoupper($country);
                        }
                        $org = $json['org'] ?? null;
                        if (is_string($org) && $org !== '') {
                            $result['org'] = $org;
                        }
                        $asn = $json['asn'] ?? null;
                        if (is_string($asn) && $asn !== '') {
                            $result['asn'] = $asn;
                        }
                    }
                }
            } catch (Throwable $e) {
            }

            // Persist to disk cache
            if (! is_dir($cacheDir)) {
                @mkdir($cacheDir, 0700, true);
            }
            @file_put_contents($cacheFile, json_encode($result), LOCK_EX);

            return $result;
        }

        /**
         * Relintio agent protocol v2 — see contracts/agent-protocol-v2.md.
         *
         * Offline by design: the licence key is the only secret involved, so a
         * passport verifies with no call back to the control plane.
         *
         * @return array<string,mixed>|null
         */
        private static function verifySignedPassport(string $value): ?array
        {
            if (strncmp($value, 'v2.', 3) !== 0) {
                return null;
            }

            $parts = explode('.', $value);
            if (count($parts) !== 3) {
                return null;
            }

            $raw = base64_decode(strtr($parts[1], '-_', '+/'), true);
            $sig = base64_decode(strtr($parts[2], '-_', '+/'), true);
            if ($raw === false || $sig === false || $raw === '' || $sig === '') {
                return null;
            }

            if (! hash_equals(hash_hmac('sha256', $raw, self::$licenseKey, true), $sig)) {
                return null;
            }

            $payload = json_decode($raw, true);
            if (! is_array($payload)) {
                return null;
            }

            // 60s of slack for clock skew against the challenge server.
            if ((int) ($payload['exp'] ?? 0) + 60 < time()) {
                return null;
            }

            if (! hash_equals((string) ($payload['b'] ?? ''), self::passportBinding())) {
                return null;
            }

            return $payload;
        }

        /**
         * Signature for one ingest call.
         *
         * $json must be the exact bytes that will be transmitted. Re-encoding
         * the payload after signing produces a signature the server cannot
         * reproduce — key order and escaping both matter.
         */
        /**
         * Split "Name: value" header lines into the map wp_remote_post takes.
         *
         * signingHeaders() emits the line form because two of the three
         * transports here want exactly that, and the WordPress HTTP API is the
         * odd one out. Converting at the one call site that needs it keeps a
         * single canonical representation of the headers.
         *
         * @param  array<int,string>  $lines
         * @return array<string,string>
         */
        private static function headerPairs(array $lines): array
        {
            $pairs = [];
            foreach ($lines as $line) {
                $split = explode(': ', $line, 2);
                if (count($split) === 2) {
                    $pairs[$split[0]] = $split[1];
                }
            }

            return $pairs;
        }

        private static function signRequest(string $json, int $timestamp, string $nonce): string
        {
            $base = 'v1:'.$timestamp.':'.$nonce.':'.hash('sha256', $json);

            return hash_hmac('sha256', $base, self::$licenseKey);
        }

        /**
         * Ready-made signing headers, in the "Name: value" form cURL and the
         * stream context both take. Nonce is fresh per request.
         *
         * @return array<int,string>
         */
        private static function signingHeaders(string $json): array
        {
            $timestamp = time();
            $nonce = rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');

            return [
                'X-Relintio-Timestamp: '.$timestamp,
                'X-Relintio-Nonce: '.$nonce,
                'X-Relintio-Signature: v1='.self::signRequest($json, $timestamp, $nonce),
            ];
        }

        private static function mintPassport(int $ttl): string
        {
            $raw = json_encode([
                'v' => 2,
                'exp' => time() + $ttl,
                'b' => self::passportBinding(),
            ], JSON_UNESCAPED_SLASHES);

            $encode = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');

            return 'v2.'.$encode($raw).'.'.$encode(hash_hmac('sha256', $raw, self::$licenseKey, true));
        }

        /** Keep a signed-but-implausible ttl inside sane bounds. */
        private static function clampPassportTtl(mixed $ttl): int
        {
            $value = (int) ($ttl ?? 0);
            $value = $value > 0 ? $value : 86400;

            return max(300, min($value, 604800));
        }

        /**
         * Must match ChallengePassportService::binding() on the server. Raw
         * headers only — a normalised user agent would diverge and every
         * visitor would be locked out.
         */
        private static function passportBinding(): string
        {
            return substr(hash('sha256', implode('|', [
                self::$licenseKey,
                (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''),
                (string) ($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? ''),
            ])), 0, 16);
        }
    }
}

if (! defined('UP_PLATFORM_API_URL')) {
    define('UP_PLATFORM_API_URL', '{{API_URL}}');
}
