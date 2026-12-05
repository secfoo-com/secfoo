<?php

declare(strict_types=1);

namespace Secfoo\Probe;

/**
 * In-process PHP runtime sensor (#78 / #73).
 *
 * PHP-FPM model: aggregates hit counts in worker memory and flushes every N
 * requests, every `flushInterval` seconds, or on worker/request shutdown.
 * Never writes to the transport per call.
 */
final class Probe
{
    private static ?self $instance = null;

    private Config $cfg;
    private Transport $transport;
    private ComposerInventory $inventory;
    private string $sessionId;
    private bool $helloSent = false;
    private bool $sessionSent = false;
    private float $lastFlushAt;
    private int $requestsSinceFlush = 0;

    /** @var list<array<string, mixed>> */
    private array $pendingEvents = [];

    /**
     * Aggregated running totals keyed by "<symbol>\0<route>\0<auth>".
     * @var array<string, array{symbol: string, fingerprint: string, route: string, auth: string, authenticated: bool, count: int, first_seen: string, last_seen: string, entry_frame: ?string}>
     */
    private array $hitTotals = [];

    /** @var array<string, bool> */
    private array $dirtyKeys = [];

    private function __construct(Config $cfg)
    {
        $this->cfg = $cfg;
        $this->transport = new Transport($cfg);
        $this->inventory = new ComposerInventory($cfg->appRoot);
        $this->sessionId = bin2hex(random_bytes(16));
        $this->lastFlushAt = microtime(true);
    }

    public static function start(?Config $cfg = null): self
    {
        $resolved = $cfg ?? Config::fromEnv();
        $probe = new self($resolved);
        self::$instance = $probe;

        if (!$resolved->enabled || !$probe->transport->isConfigured()) {
            return $probe;
        }

        // Track Composer autoloaded classes without modifying the app.
        spl_autoload_register(static function (string $class) use ($probe): void {
            $loadEv = $probe->inventory->onClassResolved($class, $probe->sessionId);
            if ($loadEv !== null) {
                $probe->pendingEvents[] = $loadEv;
            }
        }, false, false);

        register_shutdown_function(static function () use ($probe): void {
            $probe->shutdown();
        });

        return $probe;
    }

    public static function instance(): ?self
    {
        return self::$instance;
    }

    public function enabled(): bool
    {
        return $this->cfg->enabled && $this->transport->isConfigured();
    }

    /**
     * Records a watched symbol hit in worker memory (O(1), zero socket I/O).
     */
    public function hit(
        string $symbol,
        ?string $methodOverride = null,
        ?string $routeOverride = null,
        ?bool $authOverride = null
    ): void {
        if (!$this->enabled()) {
            return;
        }
        $norm = ltrim($symbol, '\\');
        $fp = $this->cfg->watchlist[$norm] ?? null;
        if ($fp === null) {
            return;
        }

        $routeInfo = RouteResolver::resolve($methodOverride, $routeOverride, $authOverride);
        $route = $routeInfo['route'];
        $auth = $routeInfo['auth'];
        $key = $norm . "\0" . $route . "\0" . $auth;
        $now = gmdate('Y-m-d\TH:i:s\Z');

        if (!isset($this->hitTotals[$key])) {
            $this->hitTotals[$key] = [
                'symbol' => $norm,
                'fingerprint' => $fp,
                'route' => $route,
                'auth' => $auth,
                'authenticated' => $routeInfo['authenticated'],
                'count' => 1,
                'first_seen' => $now,
                'last_seen' => $now,
                'entry_frame' => $this->captureEntryFrame(),
            ];
        } else {
            $this->hitTotals[$key]['count']++;
            $this->hitTotals[$key]['last_seen'] = $now;
        }
        $this->dirtyKeys[$key] = true;
    }

    /**
     * Called at the end of an HTTP request in long-lived PHP-FPM workers.
     * Flushes only when request count or flush interval threshold is reached.
     */
    public function endRequest(): void
    {
        if (!$this->enabled()) {
            return;
        }
        $this->requestsSinceFlush++;
        $elapsed = microtime(true) - $this->lastFlushAt;
        if ($this->requestsSinceFlush >= $this->cfg->flushEveryRequests || $elapsed >= $this->cfg->flushInterval) {
            $this->flush();
        }
    }

    public function flush(): void
    {
        if (!$this->enabled()) {
            return;
        }
        if (function_exists('secfoo_drain_hits')) {
            $extHits = secfoo_drain_hits();
            if (is_array($extHits)) {
                foreach ($extHits as $sym => $count) {
                    if (is_string($sym) && is_int($count) && $count > 0) {
                        for ($i = 0; $i < $count; $i++) {
                            $this->hit($sym);
                        }
                    }
                }
            }
        }

        $lines = [];
        if (!$this->helloSent) {
            $this->helloSent = true;
            $lines[] = $this->encode([
                'type' => 'hello',
                'protocol' => 1,
                'runtime' => 'php',
                'runtime_version' => PHP_VERSION,
                'probe_version' => '0.1.0',
                'pid' => getmypid() ?: 1,
                'host' => gethostname() ?: 'localhost',
            ]);
        }
        if (!$this->sessionSent) {
            $this->sessionSent = true;
            $lines[] = $this->encode([
                'type' => 'session',
                'id' => $this->sessionId,
                'language' => 'php',
                'runtime' => PHP_VERSION,
                'source' => 'sensor',
                'app' => $this->cfg->service,
                'env' => $this->cfg->env,
                'started_at' => gmdate('Y-m-d\TH:i:s\Z'),
            ]);
        }
        foreach ($this->pendingEvents as $ev) {
            $lines[] = $this->encode($ev);
        }
        $this->pendingEvents = [];

        foreach ($this->dirtyKeys as $key => $_) {
            $agg = $this->hitTotals[$key];
            $payload = [
                'type' => 'hit',
                'session' => $this->sessionId,
                'finding_fingerprint' => $agg['fingerprint'],
                'symbol' => $agg['symbol'],
                'route' => $agg['route'],
                'auth' => $agg['auth'],
                'authenticated' => $agg['authenticated'],
                'count' => $agg['count'],
                'first_seen' => $agg['first_seen'],
                'last_seen' => $agg['last_seen'],
            ];
            if ($agg['entry_frame'] !== null) {
                $payload['entry_frame'] = $agg['entry_frame'];
                $payload['frame'] = $agg['entry_frame'];
            }
            $lines[] = $this->encode($payload);
        }
        $this->dirtyKeys = [];

        $validLines = array_values(array_filter($lines, static fn (?string $l): bool => $l !== null));
        if ($validLines !== []) {
            $this->transport->writeLines($validLines);
        }
        $this->lastFlushAt = microtime(true);
        $this->requestsSinceFlush = 0;
    }

    public function shutdown(): void
    {
        if (!$this->enabled()) {
            return;
        }
        $this->flush();
        $this->transport->close();
    }

    private function captureEntryFrame(): ?string
    {
        $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 5);
        foreach ($trace as $frame) {
            $file = $frame['file'] ?? null;
            $line = $frame['line'] ?? null;
            if (is_string($file) && $file !== '' && is_int($line) && $line > 0) {
                if (str_contains($file, 'secfoo-probe')) {
                    continue;
                }
                return str_replace('\\', '/', $file) . ':' . $line;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $event
     */
    private function encode(array $event): ?string
    {
        $json = json_encode($event, JSON_UNESCAPED_SLASHES);
        return is_string($json) ? $json : null;
    }
}
