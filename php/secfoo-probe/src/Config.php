<?php

declare(strict_types=1);

namespace Secfoo\Probe;

/**
 * Runtime configuration for the Secfoo PHP sensor (#78 / #73).
 * Rule 0: enabled is true strictly when SECFOO_SENSOR === "1".
 */
final class Config
{
    public bool $enabled;
    public string $endpoint;
    public string $eventsOut;
    public string $token;
    public string $service;
    public string $env;
    public string $appRoot;
    public float $flushInterval;
    public int $flushEveryRequests;
    /** @var array<string, string> symbol => finding_fingerprint */
    public array $watchlist;

    private function __construct(
        bool $enabled,
        string $endpoint,
        string $eventsOut,
        string $token,
        string $service,
        string $env,
        string $appRoot,
        float $flushInterval,
        int $flushEveryRequests,
        array $watchlist
    ) {
        $this->enabled = $enabled;
        $this->endpoint = $endpoint;
        $this->eventsOut = $eventsOut;
        $this->token = $token;
        $this->service = $service;
        $this->env = $env;
        $this->appRoot = $appRoot;
        $this->flushInterval = $flushInterval;
        $this->flushEveryRequests = $flushEveryRequests;
        $this->watchlist = $watchlist;
    }

    public static function fromEnv(): self
    {
        $enabled = trim((string) (getenv('SECFOO_SENSOR') ?: '')) === '1';
        $endpoint = trim((string) (getenv('SECFOO_SENSOR_ADDR') ?: getenv('SECFOO_ENDPOINT') ?: ''));
        $eventsOut = trim((string) (getenv('SECFOO_EVENTS_OUT') ?: ''));
        $token = trim((string) (getenv('SECFOO_SENSOR_KEY') ?: getenv('SECFOO_TOKEN') ?: ''));
        $service = trim((string) (getenv('SECFOO_SERVICE') ?: 'php-app'));
        $env = trim((string) (getenv('SECFOO_ENV') ?: 'prod'));
        $appRoot = trim((string) (getenv('SECFOO_APP_ROOT') ?: getcwd() ?: '.'));

        $flushRaw = trim((string) (getenv('SECFOO_FLUSH_INTERVAL') ?: '0.5'));
        $flushInterval = is_numeric($flushRaw) && (float) $flushRaw > 0 ? (float) $flushRaw : 0.5;

        $reqRaw = trim((string) (getenv('SECFOO_FLUSH_REQUESTS') ?: '25'));
        $flushEveryRequests = ctype_digit($reqRaw) && (int) $reqRaw > 0 ? (int) $reqRaw : 25;

        $watchlist = [];
        $wlPath = trim((string) (getenv('SECFOO_WATCHLIST') ?: ''));
        if ($wlPath !== '' && is_file($wlPath)) {
            $watchlist = self::loadWatchlistFile($wlPath);
        }
        $watchEnv = trim((string) (getenv('SECFOO_WATCH') ?: ''));
        if ($watchEnv !== '') {
            foreach (explode(',', $watchEnv) as $part) {
                $sym = ltrim(trim($part), '\\');
                if ($sym !== '' && !isset($watchlist[$sym])) {
                    $watchlist[$sym] = $sym;
                }
            }
        }

        return new self(
            $enabled,
            $endpoint,
            $eventsOut,
            $token,
            $service,
            $env,
            $appRoot,
            $flushInterval,
            $flushEveryRequests,
            $watchlist
        );
    }

    /**
     * @return array<string, string>
     */
    private static function loadWatchlistFile(string $path): array
    {
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return [];
        }
        if (str_starts_with($raw, "\xEF\xBB\xBF")) {
            $raw = substr($raw, 3);
        }
        $doc = json_decode($raw, true);
        if (!is_array($doc) || !isset($doc['entries']) || !is_array($doc['entries'])) {
            return [];
        }
        $out = [];
        foreach ($doc['entries'] as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $fp = is_string($entry['finding_fingerprint'] ?? null)
                ? trim($entry['finding_fingerprint'])
                : '';
            $symbols = $entry['symbols'] ?? [];
            if (!is_array($symbols)) {
                continue;
            }
            foreach ($symbols as $sym) {
                if (!is_string($sym)) {
                    continue;
                }
                $clean = ltrim(trim($sym), '\\');
                if ($clean === '') {
                    continue;
                }
                $out[$clean] = $fp !== '' ? $fp : $clean;
            }
        }
        return $out;
    }
}
