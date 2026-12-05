<?php

declare(strict_types=1);

namespace Secfoo\Probe;

/**
 * Extracts sanitized route templates and auth state for Laravel, Symfony,
 * WordPress REST, or plain PHP-FPM without ever reading superglobals' query
 * strings, request bodies, or function arguments (#69).
 */
final class RouteResolver
{
    /**
     * @return array{route: string, auth: string, authenticated: bool}
     */
    public static function resolve(?string $methodOverride = null, ?string $routeOverride = null, ?bool $authOverride = null): array
    {
        $method = $methodOverride !== null ? strtoupper(trim($methodOverride)) : self::safeMethod();
        $route = $routeOverride !== null ? self::sanitizeRoute($routeOverride) : '';
        $authenticated = $authOverride ?? false;

        if ($route === '') {
            // 1. Laravel Route::current()->uri()
            if (class_exists('Illuminate\\Support\\Facades\\Route', false)) {
                try {
                    $current = \Illuminate\Support\Facades\Route::current();
                    if (is_object($current) && method_exists($current, 'uri')) {
                        $route = self::sanitizeRoute((string) $current->uri());
                        if ($method === '' && method_exists($current, 'methods')) {
                            $methods = (array) $current->methods();
                            if ($methods !== []) {
                                $method = strtoupper((string) $methods[0]);
                            }
                        }
                    }
                } catch (\Throwable) {
                    // Fail-open
                }
            }
        }

        if ($route === '') {
            // 2. Symfony _route template (or request attribute)
            $symRoute = $_SERVER['_route'] ?? null;
            if (is_string($symRoute) && $symRoute !== '') {
                $route = self::sanitizeRoute($symRoute);
            }
        }

        if ($route === '' && class_exists('WP_REST_Server', false)) {
            // 3. WordPress REST route template
            global $wp_rest_server;
            if (is_object($wp_rest_server) && method_exists($wp_rest_server, 'get_current_route')) {
                $wpRoute = (string) $wp_rest_server->get_current_route();
                if ($wpRoute !== '') {
                    $route = self::sanitizeRoute($wpRoute);
                }
            }
        }

        if ($authOverride === null) {
            // Never inspect header values (tokens/cookies); only check presence flags.
            $authenticated = !empty($_SERVER['HTTP_AUTHORIZATION']) || !empty($_SERVER['PHP_AUTH_USER']);
        }

        if ($route === '') {
            return [
                'route' => 'unknown',
                'auth' => $authenticated ? 'authenticated' : 'unknown',
                'authenticated' => $authenticated,
            ];
        }

        $formatted = $method !== '' ? ($method . ' ' . $route) : $route;
        return [
            'route' => $formatted,
            'auth' => $authenticated ? 'authenticated' : 'anonymous',
            'authenticated' => $authenticated,
        ];
    }

    private static function safeMethod(): string
    {
        $m = $_SERVER['REQUEST_METHOD'] ?? '';
        return is_string($m) ? strtoupper(trim($m)) : '';
    }

    public static function sanitizeRoute(string $raw): string
    {
        $s = trim($raw);
        if ($s === '') {
            return '';
        }
        $qPos = strcspn($s, '?#');
        if ($qPos < strlen($s)) {
            $s = substr($s, 0, $qPos);
        }
        $schemePos = strpos($s, '://');
        if ($schemePos !== false) {
            $rest = substr($s, $schemePos + 3);
            $slashPos = strpos($rest, '/');
            $s = $slashPos !== false ? substr($rest, $slashPos) : '/';
        }
        if ($s[0] !== '/') {
            $s = '/' . $s;
        }
        $parts = explode('/', $s);
        foreach ($parts as $i => $seg) {
            if ($i === 0 || $seg === '') {
                continue;
            }
            if (ctype_digit($seg) || preg_match('/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/', $seg) === 1) {
                $parts[$i] = '{id}';
            }
        }
        return implode('/', $parts);
    }
}
