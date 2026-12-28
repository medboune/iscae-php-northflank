<?php
declare(strict_types=1);

/**
 * ISCAE single-file reverse proxy — PHP 8.0+
 *
 * Upload as index.php. Keep UPSTREAM_URL fixed: this is intentionally not an
 * open proxy. Configuration can be changed below or supplied as environment
 * variables on hosts that support them.
 */

@ini_set('zlib.output_compression', 'Off');
@ini_set('output_buffering', 'Off');
@set_time_limit(180);

function iscae_env(string $name, string $fallback): string
{
    $value = getenv($name);
    return $value === false || trim($value) === '' ? $fallback : trim($value);
}

function iscae_int_env(string $name, int $fallback, int $minimum = 0): int
{
    $raw = getenv($name);
    if ($raw === false || trim($raw) === '') {
        return $fallback;
    }
    if (!preg_match('/^\d+$/', trim($raw))) {
        return $fallback;
    }
    return max($minimum, (int) $raw);
}

function iscae_config(): array
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }

    $config = [
        'upstream' => iscae_env('UPSTREAM_URL', 'https://www.iscae.mr'),
        'public_origin' => iscae_env('PUBLIC_ORIGIN', 'https://iscae.edu.mr'),
        'allowed_hosts' => iscae_env('ALLOWED_HOSTS', 'iscae.edu.mr,www.iscae.edu.mr'),
        'cookie_domain' => iscae_env('COOKIE_DOMAIN', ''),
        'cache_dir' => iscae_env('CACHE_DIR', __DIR__ . '/.iscae-cache'),
        'cache_max_bytes' => iscae_int_env('CACHE_MAX_MB', 64, 1) * 1048576,
        'cache_max_item' => iscae_int_env('CACHE_MAX_ITEM_MB', 16, 1) * 1048576,
        'max_text_bytes' => iscae_int_env('MAX_TEXT_MB', 8, 1) * 1048576,
        'static_ttl' => iscae_int_env('STATIC_CACHE_TTL', 604800),
        'html_ttl' => iscae_int_env('HTML_CACHE_TTL', 30),
        'connect_timeout' => iscae_int_env('CONNECT_TIMEOUT', 10, 1),
        'request_timeout' => iscae_int_env('REQUEST_TIMEOUT', 180, 5),
        'local_files_dir' => iscae_env('LOCAL_FILES_DIR', ''),
        'local_node28_file' => iscae_env('LOCAL_NODE28_FILE', ''),
    ];

    foreach (['upstream', 'public_origin'] as $key) {
        if (strcasecmp($config[$key], 'auto') === 0 && $key === 'public_origin') {
            continue;
        }
        $parts = parse_url(rtrim($config[$key], '/'));
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host']) ||
            !in_array(strtolower($parts['scheme']), ['http', 'https'], true) ||
            isset($parts['user']) || isset($parts['pass']) || isset($parts['path']) ||
            isset($parts['query']) || isset($parts['fragment'])) {
            throw new RuntimeException(strtoupper($key) . ' must be a valid HTTP(S) origin without a path.');
        }
        $config[$key] = strtolower($parts['scheme']) . '://' . $parts['host'] .
            (isset($parts['port']) ? ':' . $parts['port'] : '');
    }

    if (!function_exists('curl_init')) {
        throw new RuntimeException('The PHP cURL extension is required.');
    }
    return $config;
}

function iscae_error(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: text/plain; charset=UTF-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    if (strcasecmp($_SERVER['REQUEST_METHOD'] ?? 'GET', 'HEAD') !== 0) {
        echo $message;
    }
    exit;
}

function iscae_request_headers(): array
{
    if (function_exists('getallheaders')) {
        $raw = getallheaders();
        if (is_array($raw)) {
            return $raw;
        }
    }
    $headers = [];
    foreach ($_SERVER as $key => $value) {
        if (str_starts_with($key, 'HTTP_')) {
            $name = str_replace(' ', '-', ucwords(strtolower(str_replace('_', ' ', substr($key, 5)))));
            $headers[$name] = $value;
        }
    }
    if (isset($_SERVER['CONTENT_TYPE'])) {
        $headers['Content-Type'] = $_SERVER['CONTENT_TYPE'];
    }
    if (isset($_SERVER['CONTENT_LENGTH'])) {
        $headers['Content-Length'] = $_SERVER['CONTENT_LENGTH'];
    }
    return $headers;
}

function iscae_header(array $headers, string $name, string $fallback = ''): string
{
    foreach ($headers as $key => $value) {
        if (strcasecmp((string) $key, $name) === 0) {
            return is_array($value) ? (string) reset($value) : (string) $value;
        }
    }
    return $fallback;
}

function iscae_first(string $value): string
{
    return trim(explode(',', $value)[0]);
}

function iscae_parse_origin(string $origin): ?array
{
    $parts = parse_url($origin);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return null;
    }
    return $parts;
}

function iscae_public_origin(array $config, array $requestHeaders): array
{
    if (strcasecmp($config['public_origin'], 'auto') !== 0) {
        $parts = iscae_parse_origin($config['public_origin']);
        $hostname = strtolower(rtrim($parts['host'], '.'));
        $cookieDomain = $config['cookie_domain'] !== '' ? $config['cookie_domain'] : $hostname;
        if ($hostname === 'localhost' || filter_var($hostname, FILTER_VALIDATE_IP)) {
            $cookieDomain = '';
        }
        return [
            'origin' => $config['public_origin'],
            'scheme' => strtolower($parts['scheme']),
            'host' => $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : ''),
            'hostname' => $hostname,
            'port' => isset($parts['port']) ? (string) $parts['port'] : (strtolower($parts['scheme']) === 'https' ? '443' : '80'),
            'cookie_domain' => $cookieDomain,
        ];
    }

    $host = iscae_first(iscae_header($requestHeaders, 'X-Forwarded-Host'));
    if ($host === '') {
        $host = iscae_first((string) ($_SERVER['HTTP_HOST'] ?? ''));
    }
    if ($host === '' || preg_match('#[\\s/\\\\@]#', $host)) {
        iscae_error(400, 'Invalid request host');
    }

    $hostParts = parse_url('//' . $host);
    if (!is_array($hostParts) || empty($hostParts['host']) || isset($hostParts['user'])) {
        iscae_error(400, 'Invalid request host');
    }
    $hostname = strtolower(rtrim($hostParts['host'], '.'));
    $allowed = array_filter(array_map('trim', explode(',', strtolower($config['allowed_hosts']))));
    $hostAllowed = $allowed === [];
    $lowerHost = strtolower($host);
    foreach ($allowed as $candidate) {
        if ($candidate === $hostname || $candidate === $lowerHost ||
            (str_starts_with($candidate, '*.') && str_ends_with($hostname, substr($candidate, 1)))) {
            $hostAllowed = true;
            break;
        }
    }
    if (!$hostAllowed) {
        iscae_error(400, 'Invalid request host');
    }

    $scheme = strtolower(iscae_first(iscae_header($requestHeaders, 'X-Forwarded-Proto')));
    $forwarded = iscae_header($requestHeaders, 'Forwarded');
    foreach (preg_split('/[;,]/', $forwarded) ?: [] as $part) {
        $pair = explode('=', trim($part), 2);
        if (count($pair) === 2 && strcasecmp(trim($pair[0]), 'proto') === 0) {
            $candidate = strtolower(trim(trim($pair[1]), '"'));
            if (in_array($candidate, ['http', 'https'], true)) {
                $scheme = $candidate;
            }
        }
    }
    $visitor = json_decode(iscae_header($requestHeaders, 'Cf-Visitor'), true);
    if (is_array($visitor) && isset($visitor['scheme']) && in_array($visitor['scheme'], ['http', 'https'], true)) {
        $scheme = $visitor['scheme'];
    }
    if (strcasecmp(iscae_header($requestHeaders, 'X-Forwarded-Ssl'), 'on') === 0) {
        $scheme = 'https';
    }
    $port = iscae_first(iscae_header($requestHeaders, 'X-Forwarded-Port'));
    if ($port === '') {
        $port = isset($hostParts['port']) ? (string) $hostParts['port'] : '';
    }
    if ($port === '443') {
        $scheme = 'https';
    }
    if (!in_array($scheme, ['http', 'https'], true)) {
        $scheme = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') ? 'https' : 'http';
        if ($port === '' && !isset($hostParts['port'])) {
            $scheme = 'https';
        }
    }
    if ($port === '') {
        $port = $scheme === 'https' ? '443' : '80';
    }
    if (($scheme === 'https' && $port === '443') || ($scheme === 'http' && $port === '80')) {
        $host = $hostname;
        if (str_contains($hostname, ':')) {
            $host = '[' . trim($hostname, '[]') . ']';
        }
    }
    $cookieDomain = $config['cookie_domain'] !== '' ? $config['cookie_domain'] : $hostname;
    if ($hostname === 'localhost' || filter_var($hostname, FILTER_VALIDATE_IP)) {
        $cookieDomain = '';
    }
    return [
        'origin' => $scheme . '://' . $host,
        'scheme' => $scheme,
        'host' => $host,
        'hostname' => $hostname,
        'port' => $port,
        'cookie_domain' => $cookieDomain,
    ];
}

function iscae_same_internal_host(string $host, array $config, array $public): bool
{
    $hostname = strtolower(rtrim(parse_url('//' . $host, PHP_URL_HOST) ?: '', '.'));
    if ($hostname === '') {
        return false;
    }
    $upstream = iscae_parse_origin($config['upstream']);
    $candidates = [$public['hostname'], strtolower($upstream['host'])];
    foreach ($candidates as $candidate) {
        if ($hostname === $candidate || preg_replace('/^www\./', '', $hostname) === preg_replace('/^www\./', '', $candidate)) {
            return true;
        }
    }
    return false;
}

function iscae_legacy_target(string $raw, array $config, array $public): ?string
{
    $raw = html_entity_decode(trim($raw), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    if ($raw === '' || str_contains($raw, "\0")) {
        return null;
    }
    $parsed = parse_url($raw);
    if (!is_array($parsed)) {
        return null;
    }
    if (isset($parsed['scheme']) && !in_array(strtolower($parsed['scheme']), ['http', 'https'], true)) {
        return null;
    }
    if (isset($parsed['host']) && !iscae_same_internal_host($parsed['host'], $config, $public)) {
        return null;
    }
    $query = [];
    parse_str($parsed['query'] ?? '', $query);
    if (!isset($query['path']) || !is_string($query['path']) || trim($query['path']) === '') {
        return null;
    }
    $legacy = trim($query['path']);
    if (preg_match('/[\x00\r\n\\\\]/', $legacy)) {
        return null;
    }
    $target = parse_url($legacy);
    if (!is_array($target)) {
        return null;
    }
    if (isset($target['scheme']) && !in_array(strtolower($target['scheme']), ['http', 'https'], true)) {
        return null;
    }
    if ((isset($target['host']) || isset($target['scheme'])) &&
        (!isset($target['host']) || !iscae_same_internal_host($target['host'], $config, $public))) {
        return null;
    }
    $path = $target['path'] ?? '/';
    $path = '/' . ltrim($path, '/');
    unset($query['path']);
    $targetQuery = [];
    parse_str($target['query'] ?? '', $targetQuery);
    $query = array_merge($query, $targetQuery);
    $result = $path;
    if ($query !== []) {
        $result .= '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }
    $fragment = $target['fragment'] ?? ($parsed['fragment'] ?? '');
    if ($fragment !== '') {
        $result .= '#' . $fragment;
    }
    return $result;
}

function iscae_accept_html(array $headers): bool
{
    $accept = strtolower(iscae_header($headers, 'Accept'));
    return $accept === '' || str_contains($accept, 'text/html') || str_contains($accept, 'application/xhtml+xml');
}

function iscae_static_path(string $path): bool
{
    $extensions = [
        'css', 'js', 'mjs', 'map', 'json', 'png', 'jpg', 'jpeg', 'jfif', 'gif', 'webp', 'avif', 'svg', 'ico',
        'woff', 'woff2', 'ttf', 'otf', 'eot', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'zip', 'rar',
        '7z', 'mp4', 'webm', 'ogg', 'mp3', 'wav',
    ];
    return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), $extensions, true);
}

function iscae_text_type(string $contentType): bool
{
    $type = strtolower(trim(explode(';', $contentType)[0]));
    return str_starts_with($type, 'text/') || $type === 'application/json' || str_ends_with($type, '+json') ||
        $type === 'application/javascript' || $type === 'application/x-javascript' || $type === 'application/xml' ||
        str_ends_with($type, '+xml') || $type === 'application/xhtml+xml' || $type === 'image/svg+xml';
}

function iscae_cache_control(string $value): array
{
    $result = [];
    foreach (explode(',', strtolower($value)) as $part) {
        $pair = explode('=', trim($part), 2);
        if ($pair[0] !== '') {
            $result[$pair[0]] = isset($pair[1]) ? trim($pair[1], '"') : '';
        }
    }
    return $result;
}

function iscae_accepts_gzip(string $value): bool
{
    foreach (explode(',', strtolower($value)) as $part) {
        $pieces = explode(';', trim($part), 2);
        $name = trim($pieces[0]);
        if ($name !== 'gzip' && $name !== '*') {
            continue;
        }
        $params = $pieces[1] ?? '';
        if (preg_match('/(?:^|;)\s*q=0(?:\.0*)?\s*(?:;|$)/', $params)) {
            continue;
        }
        return true;
    }
    return false;
}

function iscae_weak_etag(string $body): string
{
    return 'W/"' . substr(hash('sha256', $body), 0, 32) . '"';
}

function iscae_etag_matches(string $header, string $etag): bool
{
    if ($header === '' || $etag === '') {
        return false;
    }
    foreach (explode(',', $header) as $candidate) {
        $candidate = trim($candidate);
        if ($candidate === '*' || $candidate === $etag ||
            preg_replace('/^W\//i', '', $candidate) === preg_replace('/^W\//i', '', $etag)) {
            return true;
        }
    }
    return false;
}

function iscae_rewriter(array $config, array $public): callable
{
    $upstream = iscae_parse_origin($config['upstream']);
    $upstreamHost = $upstream['host'] . (isset($upstream['port']) ? ':' . $upstream['port'] : '');
    $oldHosts = [$upstreamHost, strtolower($upstream['host'])];
    $hostname = strtolower($upstream['host']);
    $oldHosts[] = str_starts_with($hostname, 'www.') ? substr($hostname, 4) : 'www.' . $hostname;
    $oldHosts = array_values(array_unique(array_filter($oldHosts)));

    $canonical = $public['origin'];
    $escapedCanonical = str_replace('/', '\\/', $canonical);
    $encodedCanonical = urlencode($canonical);
    $bareHost = $public['hostname'];
    $pairs = [];

    $secureCanonical = 'https://' . $bareHost;
    foreach (['https', 'http'] as $scheme) {
        $origin = $scheme . '://' . $bareHost . ':443';
        $pairs[$origin] = $secureCanonical;
        $pairs[$scheme . ':\\/\\/' . $bareHost . ':443'] = str_replace('/', '\\/', $secureCanonical);
        $pairs[urlencode($origin)] = urlencode($secureCanonical);
        $pairs[strtolower(urlencode($origin))] = urlencode($secureCanonical);
    }
    $pairs['//' . $bareHost . ':443'] = '//' . $bareHost;

    $defaultPort = $public['scheme'] === 'https' ? '443' : '80';
    $publicHosts = [$bareHost . ':' . $defaultPort, $bareHost];
    if ($public['host'] !== $bareHost . ':' . $defaultPort) {
        array_unshift($publicHosts, $public['host']);
    }
    foreach (array_unique($publicHosts) as $host) {
        foreach (['https', 'http'] as $scheme) {
            $origin = $scheme . '://' . $host;
            if ($origin === $canonical) {
                continue;
            }
            $pairs[$origin] = $canonical;
            $pairs[$scheme . ':\\/\\/' . $host] = $escapedCanonical;
            $pairs[urlencode($origin)] = $encodedCanonical;
            $pairs[strtolower(urlencode($origin))] = $encodedCanonical;
        }
        if ('//' . $host !== '//' . $public['host']) {
            $pairs['//' . $host] = '//' . $public['host'];
        }
    }

    foreach ($oldHosts as $host) {
        foreach (['https', 'http'] as $scheme) {
            $origin = $scheme . '://' . $host;
            $pairs[$origin] = $canonical;
            $pairs[$scheme . ':\\/\\/' . $host] = $escapedCanonical;
            $pairs[urlencode($origin)] = $encodedCanonical;
            $pairs[strtolower(urlencode($origin))] = $encodedCanonical;
        }
        $pairs['//' . $host] = '//' . $public['host'];
        $pairs[$host] = $public['host'];
    }

    return static function (string $text) use ($pairs, $config, $public): string {
        $text = strtr($text, $pairs);
        $patterns = [
            '/\b(href|action)(\s*=\s*)"([^"]*\?path=[^"]*)"/i',
            "/\\b(href|action)(\\s*=\\s*)'([^']*\\?path=[^']*)'/i",
        ];
        foreach ($patterns as $pattern) {
            $text = preg_replace_callback($pattern, static function (array $match) use ($config, $public): string {
                $target = iscae_legacy_target($match[3], $config, $public);
                if ($target === null) {
                    return $match[0];
                }
                $quote = str_ends_with($match[0], "'") ? "'" : '"';
                return $match[1] . $match[2] . $quote . htmlspecialchars($target, ENT_QUOTES | ENT_HTML5, 'UTF-8') . $quote;
            }, $text) ?? $text;
        }
        $text = preg_replace_callback(
            '/(?<![A-Z0-9._%+\-])([A-Z0-9._%+\-]+)@(?:www\.)?iscae(?:\.edu)?\.mr(?![A-Z0-9._%+\-])/i',
            static fn(array $match): string => $match[1] . '@iscae.edu.mr',
            $text
        ) ?? $text;
        return $text;
    };
}

function iscae_rewrite_cookies(array $values, string $domain): array
{
    $result = [];
    foreach ($values as $cookie) {
        $parts = explode(';', $cookie);
        $kept = [];
        foreach ($parts as $part) {
            $trimmed = trim($part);
            if (strncasecmp($trimmed, 'Domain=', 7) === 0) {
                if ($domain === '') {
                    continue;
                }
                $trimmed = 'Domain=' . $domain;
            }
            $kept[] = $trimmed;
        }
        $result[] = implode('; ', $kept);
    }
    return $result;
}

function iscae_response_headers_set(array $headers, bool $bodyEntity = true): void
{
    $hop = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'alt-svc'];
    foreach ($headers as $name => $values) {
        $lower = strtolower((string) $name);
        if (in_array($lower, $hop, true) || (!$bodyEntity && $lower === 'content-length')) {
            continue;
        }
        if (!preg_match('/^[!#$%&\'*+.^_`|~0-9A-Za-z-]+$/', (string) $name)) {
            continue;
        }
        $values = is_array($values) ? $values : [$values];
        $replace = true;
        foreach ($values as $value) {
            $value = (string) $value;
            if (preg_match('/[\r\n]/', $value)) {
                continue;
            }
            header($name . ': ' . $value, $replace);
            $replace = false;
        }
    }
}

function iscae_add_vary(array &$headers, string $name): void
{
    $existing = [];
    if (isset($headers['Vary'])) {
        $existing = is_array($headers['Vary']) ? $headers['Vary'] : [$headers['Vary']];
    }
    foreach ($existing as $value) {
        foreach (explode(',', (string) $value) as $candidate) {
            if (strcasecmp(trim($candidate), $name) === 0) {
                return;
            }
        }
    }
    $existing[] = $name;
    $headers['Vary'] = $existing;
}

function iscae_prepare_body(string $body, array &$headers, bool $allowGzip): string
{
    unset($headers['Content-Length'], $headers['Content-Encoding']);
    $contentType = iscae_header($headers, 'Content-Type');
    if (!iscae_text_type($contentType)) {
        $headers['Content-Length'] = (string) strlen($body);
        return $body;
    }
    iscae_add_vary($headers, 'Accept-Encoding');
    if ($allowGzip && strlen($body) >= 1024) {
        $compressed = gzencode($body, 1);
        if ($compressed !== false && strlen($compressed) < strlen($body)) {
            $headers['Content-Encoding'] = 'gzip';
            $headers['Content-Length'] = (string) strlen($compressed);
            return $compressed;
        }
    }
    $headers['Content-Length'] = (string) strlen($body);
    return $body;
}

function iscae_ensure_cache_dir(array $config): bool
{
    if (!is_dir($config['cache_dir']) && !@mkdir($config['cache_dir'], 0750, true) && !is_dir($config['cache_dir'])) {
        return false;
    }
    $protection = $config['cache_dir'] . '/.htaccess';
    if (!is_file($protection)) {
        @file_put_contents($protection, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n", LOCK_EX);
    }
    return is_dir($config['cache_dir']);
}

function iscae_cache_paths(array $config, string $key): array
{
    $hash = hash('sha256', $key);
    return [
        'meta' => $config['cache_dir'] . '/' . $hash . '.json',
        'body' => $config['cache_dir'] . '/' . $hash . '.body',
        'lock' => $config['cache_dir'] . '/' . $hash . '.lock',
    ];
}

function iscae_cache_counter(array $config, string $name): void
{
    $file = $config['cache_dir'] . '/stats.json';
    $handle = @fopen($file, 'c+');
    if (!$handle) {
        return;
    }
    @flock($handle, LOCK_EX);
    $raw = stream_get_contents($handle);
    $stats = json_decode($raw ?: '', true);
    if (!is_array($stats)) {
        $stats = ['hits' => 0, 'misses' => 0];
    }
    $stats[$name] = (int) ($stats[$name] ?? 0) + 1;
    ftruncate($handle, 0);
    rewind($handle);
    fwrite($handle, json_encode($stats));
    fflush($handle);
    @flock($handle, LOCK_UN);
    fclose($handle);
}

function iscae_cache_get(array $config, string $key): ?array
{
    $paths = iscae_cache_paths($config, $key);
    if (!is_file($paths['meta']) || !is_file($paths['body'])) {
        iscae_cache_counter($config, 'misses');
        return null;
    }
    $raw = @file_get_contents($paths['meta']);
    $meta = json_decode($raw ?: '', true);
    if (!is_array($meta) || (int) ($meta['expires'] ?? 0) < time()) {
        @unlink($paths['meta']);
        @unlink($paths['body']);
        iscae_cache_counter($config, 'misses');
        return null;
    }
    $body = @file_get_contents($paths['body']);
    if ($body === false || !hash_equals((string) ($meta['body_hash'] ?? ''), hash('sha256', $body))) {
        @unlink($paths['meta']);
        @unlink($paths['body']);
        iscae_cache_counter($config, 'misses');
        return null;
    }
    @touch($paths['meta']);
    @touch($paths['body']);
    $meta['body'] = $body;
    iscae_cache_counter($config, 'hits');
    return $meta;
}

function iscae_cache_prune(array $config): void
{
    if (random_int(1, 10) !== 1) {
        return;
    }
    $files = glob($config['cache_dir'] . '/*.json') ?: [];
    $items = [];
    $total = 0;
    foreach ($files as $file) {
        if (basename($file) === 'stats.json') {
            continue;
        }
        $body = substr($file, 0, -5) . '.body';
        $size = (int) @filesize($file) + (int) @filesize($body);
        $items[] = ['meta' => $file, 'body' => $body, 'size' => $size, 'time' => (int) @filemtime($file)];
        $total += $size;
    }
    if ($total <= $config['cache_max_bytes']) {
        return;
    }
    usort($items, static fn(array $a, array $b): int => $a['time'] <=> $b['time']);
    foreach ($items as $item) {
        @unlink($item['meta']);
        @unlink($item['body']);
        $total -= $item['size'];
        if ($total <= $config['cache_max_bytes']) {
            break;
        }
    }
}

function iscae_cache_put(array $config, string $key, int $status, array $headers, string $body, int $ttl): bool
{
    if ($ttl <= 0 || strlen($body) > $config['cache_max_item'] || strlen($body) > $config['cache_max_bytes']) {
        return false;
    }
    if (!iscae_ensure_cache_dir($config)) {
        return false;
    }
    $paths = iscae_cache_paths($config, $key);
    $now = time();
    $meta = ['status' => $status, 'headers' => $headers, 'stored' => $now, 'expires' => $now + $ttl, 'body_hash' => hash('sha256', $body)];
    $tempBody = $paths['body'] . '.' . bin2hex(random_bytes(4)) . '.tmp';
    $tempMeta = $paths['meta'] . '.' . bin2hex(random_bytes(4)) . '.tmp';
    if (@file_put_contents($tempBody, $body, LOCK_EX) === false) {
        return false;
    }
    if (@file_put_contents($tempMeta, json_encode($meta), LOCK_EX) === false) {
        @unlink($tempBody);
        return false;
    }
    @rename($tempBody, $paths['body']);
    @rename($tempMeta, $paths['meta']);
    iscae_cache_prune($config);
    return true;
}

function iscae_cache_ttl(array $headers, string $kind, array $config): int
{
    if (iscae_header($headers, 'Set-Cookie') !== '') {
        return 0;
    }
    $directives = iscae_cache_control(iscae_header($headers, 'Cache-Control'));
    foreach (['no-store', 'no-cache', 'private'] as $directive) {
        if (array_key_exists($directive, $directives)) {
            return 0;
        }
    }
    foreach ($headers as $name => $values) {
        if (strcasecmp((string) $name, 'Vary') !== 0) {
            continue;
        }
        foreach ((array) $values as $value) {
            foreach (explode(',', (string) $value) as $candidate) {
                $candidate = strtolower(trim($candidate));
                if ($candidate !== '' && $candidate !== 'accept-encoding') {
                    return 0;
                }
            }
        }
    }
    foreach (['s-maxage', 'max-age'] as $name) {
        if (isset($directives[$name])) {
            return preg_match('/^\d+$/', $directives[$name]) && (int) $directives[$name] > 0 ? (int) $directives[$name] : 0;
        }
    }
    return $kind === 'static' ? $config['static_ttl'] : $config['html_ttl'];
}

function iscae_cache_stats(array $config): array
{
    $entries = 0;
    $bytes = 0;
    foreach (glob($config['cache_dir'] . '/*.json') ?: [] as $file) {
        if (basename($file) === 'stats.json') {
            continue;
        }
        $entries++;
        $bytes += (int) @filesize($file) + (int) @filesize(substr($file, 0, -5) . '.body');
    }
    $stats = json_decode((string) @file_get_contents($config['cache_dir'] . '/stats.json'), true);
    return ['entries' => $entries, 'bytes' => $bytes, 'hits' => (int) ($stats['hits'] ?? 0), 'misses' => (int) ($stats['misses'] ?? 0)];
}

function iscae_serve_entity(int $status, array $headers, string $body, array $requestHeaders, bool $fromCache = false): void
{
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if (iscae_etag_matches(iscae_header($requestHeaders, 'If-None-Match'), iscae_header($headers, 'ETag'))) {
        unset($headers['Content-Length'], $headers['Content-Encoding']);
        http_response_code(304);
        iscae_response_headers_set($headers, false);
        exit;
    }
    $body = iscae_prepare_body($body, $headers, iscae_accepts_gzip(iscae_header($requestHeaders, 'Accept-Encoding')));
    http_response_code($status);
    iscae_response_headers_set($headers);
    if ($method !== 'HEAD') {
        echo $body;
    }
    exit;
}

function iscae_serve_cached(array $entry, array $requestHeaders): void
{
    $headers = $entry['headers'];
    foreach ($headers as $name => $values) {
        if (strcasecmp((string) $name, 'Set-Cookie') === 0) {
            unset($headers[$name]);
        }
    }
    $headers['X-Proxy-Cache'] = 'HIT';
    $headers['Age'] = (string) max(0, time() - (int) $entry['stored']);
    unset($headers['Content-Length'], $headers['Content-Encoding']);
    iscae_serve_entity((int) $entry['status'], $headers, $entry['body'], $requestHeaders, true);
}

function iscae_serve_stream($stream, int $start, int $length): void
{
    if (fseek($stream, $start) !== 0) {
        return;
    }
    $remaining = $length;
    while ($remaining > 0 && !feof($stream)) {
        $chunk = fread($stream, min(131072, $remaining));
        if ($chunk === false || $chunk === '') {
            break;
        }
        echo $chunk;
        $remaining -= strlen($chunk);
        if (function_exists('fastcgi_finish_request')) {
            // Do not finish early: the client still needs the response body.
        }
        @flush();
    }
}

function iscae_serve_local_pdf(string $filename, array $requestHeaders): void
{
    $size = (int) filesize($filename);
    $mtime = (int) filemtime($filename);
    $etag = '"' . hash('sha256', basename($filename) . ':' . $size . ':' . $mtime) . '"';
    $headers = [
        'Content-Type' => 'application/pdf',
        'X-Content-Type-Options' => 'nosniff',
        'Cache-Control' => 'public, max-age=300',
        'Accept-Ranges' => 'bytes',
        'ETag' => $etag,
        'Last-Modified' => gmdate('D, d M Y H:i:s', $mtime) . ' GMT',
    ];
    if (iscae_etag_matches(iscae_header($requestHeaders, 'If-None-Match'), $etag)) {
        http_response_code(304);
        iscae_response_headers_set($headers, false);
        exit;
    }
    $start = 0;
    $length = $size;
    $status = 200;
    $range = iscae_header($requestHeaders, 'Range');
    if ($range !== '') {
        if (!preg_match('/^bytes=(\d*)-(\d*)$/i', trim($range), $match) || ($match[1] === '' && $match[2] === '')) {
            $headers['Content-Range'] = 'bytes */' . $size;
            http_response_code(416);
            iscae_response_headers_set($headers, false);
            exit;
        }
        if ($match[1] === '') {
            $suffix = (int) $match[2];
            $start = max(0, $size - $suffix);
            $end = $size - 1;
        } else {
            $start = (int) $match[1];
            $end = $match[2] === '' ? $size - 1 : min((int) $match[2], $size - 1);
        }
        if ($start >= $size || $end < $start || $size === 0) {
            $headers['Content-Range'] = 'bytes */' . $size;
            http_response_code(416);
            iscae_response_headers_set($headers, false);
            exit;
        }
        $length = $end - $start + 1;
        $status = 206;
        $headers['Content-Range'] = sprintf('bytes %d-%d/%d', $start, $end, $size);
    }
    $headers['Content-Length'] = (string) $length;
    http_response_code($status);
    iscae_response_headers_set($headers);
    if (strcasecmp($_SERVER['REQUEST_METHOD'] ?? 'GET', 'HEAD') !== 0) {
        $stream = fopen($filename, 'rb');
        if ($stream) {
            iscae_serve_stream($stream, $start, $length);
            fclose($stream);
        }
    }
    exit;
}

function iscae_try_local(string $path, array $config, array $public, array $requestHeaders, string $method): void
{
    if ($method !== 'GET' && $method !== 'HEAD') {
        return;
    }
    if ($config['local_node28_file'] !== '' && trim($path, '/') === 'node/28') {
        $body = @file_get_contents($config['local_node28_file']);
        if ($body === false || strlen($body) > $config['max_text_bytes']) {
            iscae_error(404, 'Local page unavailable');
        }
        $rewrite = iscae_rewriter($config, $public);
        $body = $rewrite($body);
        $headers = [
            'Content-Type' => 'text/html; charset=UTF-8',
            'Cache-Control' => 'no-cache',
            'X-Content-Type-Options' => 'nosniff',
            'ETag' => iscae_weak_etag($body),
            'X-Proxy-Cache' => 'LOCAL',
        ];
        iscae_serve_entity(200, $headers, $body, $requestHeaders);
    }
    if ($config['local_files_dir'] === '' || strtolower(pathinfo($path, PATHINFO_EXTENSION)) !== 'pdf') {
        return;
    }
    $root = realpath($config['local_files_dir']);
    if ($root === false || !is_dir($root)) {
        return;
    }
    $decoded = rawurldecode($path);
    if (preg_match('/[\x00\\\\]/', $decoded)) {
        iscae_error(400, 'Invalid local file');
    }
    $segments = [];
    foreach (explode('/', $decoded) as $segment) {
        if ($segment === '' || $segment === '.') {
            continue;
        }
        if ($segment === '..') {
            array_pop($segments);
            continue;
        }
        $segments[] = $segment;
    }
    $candidate = $root . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments);
    $resolved = realpath($candidate);
    if ($resolved === false) {
        return;
    }
    $prefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (!str_starts_with($resolved, $prefix) || !is_file($resolved)) {
        iscae_error(400, 'Invalid local file');
    }
    iscae_serve_local_pdf($resolved, $requestHeaders);
}

function iscae_rewrite_request_origin(array &$headers, array $config, array $public): void
{
    $upstream = iscae_parse_origin($config['upstream']);
    $upstreamOrigin = strtolower($upstream['scheme']) . '://' . $upstream['host'] .
        (isset($upstream['port']) ? ':' . $upstream['port'] : '');
    foreach (['Origin', 'Referer'] as $name) {
        $value = iscae_header($headers, $name);
        if ($value === '') {
            continue;
        }
        $parts = parse_url($value);
        if (!is_array($parts) || empty($parts['host']) || !iscae_same_internal_host($parts['host'], $config, $public)) {
            continue;
        }
        $actualName = $name;
        foreach ($headers as $key => $_) {
            if (strcasecmp((string) $key, $name) === 0) {
                $actualName = $key;
                break;
            }
        }
        if ($name === 'Origin') {
            $headers[$actualName] = $upstreamOrigin;
            continue;
        }
        $path = $parts['path'] ?? '/';
        $query = isset($parts['query']) ? '?' . $parts['query'] : '';
        $fragment = isset($parts['fragment']) ? '#' . $parts['fragment'] : '';
        $headers[$actualName] = $upstreamOrigin . $path . $query . $fragment;
    }
}

function iscae_fetch_upstream(string $url, string $method, array $config, array $public, array $requestHeaders): array
{
    $upstream = iscae_parse_origin($config['upstream']);
    $skip = [
        'host', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer',
        'transfer-encoding', 'upgrade', 'content-length', 'accept-encoding', 'x-forwarded-for', 'x-forwarded-host',
        'x-forwarded-proto', 'x-forwarded-port', 'x-forwarded-ssl', 'forwarded', 'cf-visitor', 'expect',
    ];
    $outHeaders = [];
    foreach ($requestHeaders as $name => $value) {
        if (!in_array(strtolower((string) $name), $skip, true)) {
            $outHeaders[] = $name . ': ' . (is_array($value) ? implode(', ', $value) : $value);
        }
    }
    iscae_rewrite_request_origin($requestHeaders, $config, $public);
    foreach (['Origin', 'Referer'] as $special) {
        $value = iscae_header($requestHeaders, $special);
        if ($value !== '') {
            $found = false;
            foreach ($outHeaders as &$line) {
                if (stripos($line, $special . ':') === 0) {
                    $line = $special . ': ' . $value;
                    $found = true;
                    break;
                }
            }
            unset($line);
            if (!$found) {
                $outHeaders[] = $special . ': ' . $value;
            }
        }
    }

    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    $forwardedFor = iscae_first(iscae_header($requestHeaders, 'X-Forwarded-For'));
    if ($remote !== '') {
        $forwardedFor = $forwardedFor === '' ? $remote : $forwardedFor . ', ' . $remote;
    }
    $outHeaders = array_merge($outHeaders, [
        'Host: ' . $upstream['host'] . (isset($upstream['port']) ? ':' . $upstream['port'] : ''),
        'Accept-Encoding: identity',
        'X-Forwarded-Host: ' . $public['host'],
        'X-Forwarded-Proto: ' . $public['scheme'],
        'X-Forwarded-Port: ' . $public['port'],
        'Forwarded: proto=' . $public['scheme'] . ';host="' . $public['host'] . '"',
        'Cf-Visitor: {"scheme":"' . $public['scheme'] . '"}',
    ]);
    if ($public['scheme'] === 'https') {
        $outHeaders[] = 'X-Forwarded-Ssl: on';
    }
    if ($forwardedFor !== '') {
        $outHeaders[] = 'X-Forwarded-For: ' . $forwardedFor;
    }

    $body = null;
    if (!in_array($method, ['GET', 'HEAD'], true)) {
        $length = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
        if ($length > 32 * 1048576) {
            iscae_error(413, 'Request body too large');
        }
        $body = file_get_contents('php://input');
        if ($body === false) {
            $body = '';
        }
        $outHeaders[] = 'Content-Length: ' . strlen($body);
        $outHeaders[] = 'Expect:';
    }

    $responseHeaders = [];
    $temp = fopen('php://temp/maxmemory:8388608', 'w+b');
    if ($temp === false) {
        iscae_error(500, 'Unable to allocate response buffer');
    }
    $curl = curl_init($url);
    curl_setopt_array($curl, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => $config['connect_timeout'],
        CURLOPT_TIMEOUT => $config['request_timeout'],
        CURLOPT_HTTPHEADER => $outHeaders,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2TLS,
        CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$responseHeaders): int {
            $length = strlen($line);
            $trimmed = trim($line);
            if ($trimmed === '') {
                return $length;
            }
            if (preg_match('#^HTTP/\S+\s+\d+#i', $trimmed)) {
                $responseHeaders = [];
                return $length;
            }
            $pair = explode(':', $trimmed, 2);
            if (count($pair) === 2) {
                $name = trim($pair[0]);
                $value = trim($pair[1]);
                $actual = $name;
                foreach ($responseHeaders as $existing => $_) {
                    if (strcasecmp((string) $existing, $name) === 0) {
                        $actual = $existing;
                        break;
                    }
                }
                if (!isset($responseHeaders[$actual])) {
                    $responseHeaders[$actual] = [];
                }
                if (!is_array($responseHeaders[$actual])) {
                    $responseHeaders[$actual] = [$responseHeaders[$actual]];
                }
                $responseHeaders[$actual][] = $value;
            }
            return $length;
        },
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use ($temp): int {
            $written = fwrite($temp, $chunk);
            return $written === false ? 0 : $written;
        },
    ]);
    if ($method === 'HEAD') {
        curl_setopt($curl, CURLOPT_NOBODY, true);
    }
    if ($body !== null) {
        curl_setopt($curl, CURLOPT_POSTFIELDS, $body);
    }
    $ok = curl_exec($curl);
    if ($ok === false) {
        $error = curl_error($curl);
        fclose($temp);
        curl_close($curl);
        error_log('ISCAE upstream error: ' . $error);
        iscae_error(502, 'Le service est temporairement indisponible. الخدمة غير متاحة مؤقتًا.');
    }
    $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    curl_close($curl);
    rewind($temp);
    return ['status' => $status, 'headers' => $responseHeaders, 'stream' => $temp];
}

function iscae_health(array $config): void
{
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if ($method !== 'GET' && $method !== 'HEAD') {
        iscae_error(405, 'Method not allowed');
    }
    header('Content-Type: application/json; charset=UTF-8');
    header('Cache-Control: no-store');
    $payload = json_encode([
        'status' => 'ok',
        'runtime' => 'php',
        'version' => '1.0.1',
        'cache' => iscae_cache_stats($config),
        'public_origin' => $config['public_origin'],
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    header('Content-Length: ' . strlen($payload));
    if ($method !== 'HEAD') {
        echo $payload;
    }
    exit;
}

function iscae_run(): void
{
    try {
        $config = iscae_config();
    } catch (Throwable $error) {
        error_log('ISCAE configuration error: ' . $error->getMessage());
        iscae_error(500, 'Proxy configuration error');
    }

    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    if (!preg_match('/^[A-Z]+$/', $method)) {
        iscae_error(400, 'Invalid request method');
    }
    $requestHeaders = iscae_request_headers();
    $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
    if ($uri === '' || $uri[0] !== '/' || preg_match('/[\x00\r\n]/', $uri)) {
        iscae_error(400, 'Invalid request URI');
    }
    $path = (string) (parse_url($uri, PHP_URL_PATH) ?? '/');
    if ($path === '/_proxy_health') {
        iscae_health($config);
    }

    iscae_ensure_cache_dir($config);
    $public = iscae_public_origin($config, $requestHeaders);
    $legacy = iscae_legacy_target($uri, $config, $public);
    if ($legacy !== null) {
        $uri = explode('#', $legacy, 2)[0];
        $path = (string) (parse_url($uri, PHP_URL_PATH) ?? '/');
    }
    iscae_try_local($path, $config, $public, $requestHeaders, $method);

    $requestCacheControl = iscae_cache_control(iscae_header($requestHeaders, 'Cache-Control'));
    $bypass = isset($requestCacheControl['no-cache']) || isset($requestCacheControl['no-store']);
    $kind = 'none';
    if (($method === 'GET' || $method === 'HEAD') && iscae_header($requestHeaders, 'Range') === '') {
        if (iscae_static_path($path)) {
            $kind = 'static';
        } elseif ($config['html_ttl'] > 0 && iscae_header($requestHeaders, 'Cookie') === '' &&
            iscae_header($requestHeaders, 'Authorization') === '' && iscae_accept_html($requestHeaders)) {
            $kind = 'html';
        }
    }
    $cacheKey = '';
    if ($kind !== 'none') {
        $cacheKey = $public['origin'] . '|' . $kind . '|' . $uri;
        if (!$bypass) {
            $cached = iscae_cache_get($config, $cacheKey);
            if ($cached !== null) {
                iscae_serve_cached($cached, $requestHeaders);
            }
        }
    }

    $lock = null;
    if ($cacheKey !== '' && !$bypass) {
        $paths = iscae_cache_paths($config, $cacheKey);
        $lock = @fopen($paths['lock'], 'c');
        if ($lock) {
            @flock($lock, LOCK_EX);
            $cached = iscae_cache_get($config, $cacheKey);
            if ($cached !== null) {
                @flock($lock, LOCK_UN);
                fclose($lock);
                iscae_serve_cached($cached, $requestHeaders);
            }
        }
    }

    $upstreamUrl = rtrim($config['upstream'], '/') . $uri;
    $response = iscae_fetch_upstream($upstreamUrl, $method, $config, $public, $requestHeaders);
    $status = $response['status'];
    $headers = $response['headers'];
    $stream = $response['stream'];
    $rewrite = iscae_rewriter($config, $public);

    unset($headers['Alt-Svc']);
    foreach (['Location', 'Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'Link', 'Access-Control-Allow-Origin'] as $name) {
        foreach ($headers as $actual => $values) {
            if (strcasecmp((string) $actual, $name) === 0) {
                $headers[$actual] = array_map(static fn(string $value): string => $rewrite($value), (array) $values);
            }
        }
    }
    $cookies = [];
    foreach ($headers as $name => $values) {
        if (strcasecmp((string) $name, 'Set-Cookie') === 0) {
            $cookies = iscae_rewrite_cookies((array) $values, $public['cookie_domain']);
            unset($headers[$name]);
            break;
        }
    }
    if ($cookies !== []) {
        $headers['Set-Cookie'] = $cookies;
    }
    if ($kind !== 'none') {
        $headers['X-Proxy-Cache'] = 'MISS';
    }

    if ($status < 200 || $status === 204 || $status === 304) {
        if ($lock) {
            @flock($lock, LOCK_UN);
            fclose($lock);
        }
        fclose($stream);
        http_response_code($status);
        iscae_response_headers_set($headers, false);
        exit;
    }

    $stat = fstat($stream);
    $size = (int) ($stat['size'] ?? 0);
    $contentType = iscae_header($headers, 'Content-Type');
    $encoding = strtolower(trim(iscae_header($headers, 'Content-Encoding')));
    $isText = iscae_text_type($contentType);
    $canBuffer = $encoding === '' || $encoding === 'identity';
    $shouldBuffer = $canBuffer && (($isText && $size <= $config['max_text_bytes']) ||
        ($kind === 'static' && $method === 'GET' && $status === 200 && $size <= $config['cache_max_item']));

    if ($shouldBuffer) {
        $body = stream_get_contents($stream);
        fclose($stream);
        if ($body === false) {
            $body = '';
        }
        unset($headers['Content-Length'], $headers['Content-Encoding'], $headers['Age']);
        if ($isText) {
            $body = $rewrite($body);
            $headers['ETag'] = iscae_weak_etag($body);
            unset($headers['Content-MD5']);
        }
        if ($method === 'GET' && $status === 200 && $cacheKey !== '' && !$bypass &&
            !isset($requestCacheControl['no-store']) && $cookies === []) {
            $ttl = iscae_cache_ttl($headers, $kind, $config);
            if ($ttl > 0) {
                $cacheHeaders = $headers;
                unset($cacheHeaders['X-Proxy-Cache'], $cacheHeaders['Content-Length'], $cacheHeaders['Content-Encoding'], $cacheHeaders['Age']);
                iscae_cache_put($config, $cacheKey, $status, $cacheHeaders, $body, $ttl);
            }
        }
        if ($lock) {
            @flock($lock, LOCK_UN);
            fclose($lock);
        }
        iscae_serve_entity($status, $headers, $body, $requestHeaders);
    }

    if ($lock) {
        @flock($lock, LOCK_UN);
        fclose($lock);
    }
    http_response_code($status);
    iscae_response_headers_set($headers);
    if ($method !== 'HEAD') {
        rewind($stream);
        $size = (int) (fstat($stream)['size'] ?? 0);
        iscae_serve_stream($stream, 0, $size);
    }
    fclose($stream);
}

if (!defined('ISCAE_PHP_LIBRARY')) {
    iscae_run();
}
