<?php

declare(strict_types=1);

namespace Secfoo\Probe;

/**
 * Non-blocking, fail-open NDJSON transport supporting tcp://, unix://,
 * http(s)://, file://, and bare file paths (#73).
 */
final class Transport
{
    private string $target;
    private string $token;
    /** @var resource|null */
    private $stream = null;
    private bool $failed = false;

    public function __construct(Config $cfg)
    {
        $this->target = $cfg->eventsOut !== '' ? $cfg->eventsOut : $cfg->endpoint;
        $this->token = $cfg->token;
    }

    public function isConfigured(): bool
    {
        return $this->target !== '';
    }

    /**
     * @param list<string> $lines
     */
    public function writeLines(array $lines): void
    {
        if ($lines === [] || $this->failed || $this->target === '') {
            return;
        }
        $payload = implode("\n", $lines) . "\n";

        if (str_starts_with($this->target, 'http://') || str_starts_with($this->target, 'https://')) {
            $this->writeHttp($payload);
            return;
        }

        if ($this->stream === null && !$this->open()) {
            return;
        }
        if ($this->stream === null) {
            return;
        }

        $written = @fwrite($this->stream, $payload);
        if ($written === false) {
            $this->failed = true;
            $this->close();
        } else {
            @fflush($this->stream);
        }
    }

    private function open(): bool
    {
        if (str_starts_with($this->target, 'tcp://') || str_starts_with($this->target, 'unix://')) {
            $errno = 0;
            $errstr = '';
            $sock = @stream_socket_client($this->target, $errno, $errstr, 0.25);
            if ($sock === false) {
                $this->failed = true;
                return false;
            }
            @stream_set_blocking($sock, false);
            @stream_set_timeout($sock, 0, 250000);
            $this->stream = $sock;
            if ($this->token !== '') {
                $auth = json_encode(['type' => 'auth', 'token' => $this->token]);
                if (is_string($auth)) {
                    @fwrite($this->stream, $auth . "\n");
                }
            }
            return true;
        }

        $filePath = str_starts_with($this->target, 'file://')
            ? substr($this->target, 7)
            : $this->target;
        $dir = dirname($filePath);
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $fh = @fopen($filePath, 'ab');
        if ($fh === false) {
            $this->failed = true;
            return false;
        }
        $this->stream = $fh;
        return true;
    }

    private function writeHttp(string $payload): void
    {
        $headers = "Content-Type: application/x-ndjson\r\n";
        if ($this->token !== '') {
            $headers .= "Authorization: Bearer {$this->token}\r\n";
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => $headers,
                'content' => $payload,
                'timeout' => 0.5,
                'ignore_errors' => true,
            ],
        ]);
        if (@file_get_contents($this->target, false, $ctx) === false) {
            $this->failed = true;
        }
    }

    public function close(): void
    {
        if ($this->stream !== null) {
            @fclose($this->stream);
            $this->stream = null;
        }
    }
}
