<?php

declare(strict_types=1);

namespace Secfoo\Probe;

/**
 * Reads Composer `vendor/composer/installed.json` and emits `#53` `load` events
 * only when a class belonging to that package is actually resolved/autoloaded (#68).
 */
final class ComposerInventory
{
    /** @var array<string, array{package: string, version: string, path: string}> */
    private array $packagesByPrefix = [];
    /** @var array<string, bool> */
    private array $emitted = [];

    public function __construct(string $appRoot)
    {
        $this->indexInstalledJson($appRoot);
    }

    private function indexInstalledJson(string $appRoot): void
    {
        $installedPath = rtrim($appRoot, "/\\") . DIRECTORY_SEPARATOR . 'vendor'
            . DIRECTORY_SEPARATOR . 'composer' . DIRECTORY_SEPARATOR . 'installed.json';
        if (!is_file($installedPath)) {
            return;
        }
        $raw = @file_get_contents($installedPath);
        if ($raw === false) {
            return;
        }
        $doc = json_decode($raw, true);
        if (!is_array($doc)) {
            return;
        }
        // Composer v2 puts packages under "packages"; Composer v1 is a top-level list.
        $packages = isset($doc['packages']) && is_array($doc['packages']) ? $doc['packages'] : $doc;
        $composerDir = dirname($installedPath);

        foreach ($packages as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = $pkg['name'] ?? null;
            $version = $pkg['version_normalized'] ?? ($pkg['version'] ?? null);
            if (!is_string($name) || $name === '' || !is_string($version) || $version === '') {
                continue;
            }
            $installRel = $pkg['install-path'] ?? ('../' . $name);
            $installPath = str_replace('\\', '/', $composerDir . '/' . $installRel);

            $autoload = $pkg['autoload'] ?? [];
            if (!is_array($autoload)) {
                continue;
            }
            foreach (['psr-4', 'psr-0'] as $psrKey) {
                $map = $autoload[$psrKey] ?? [];
                if (!is_array($map)) {
                    continue;
                }
                foreach ($map as $nsPrefix => $_dirs) {
                    if (is_string($nsPrefix) && $nsPrefix !== '') {
                        $normPrefix = ltrim($nsPrefix, '\\');
                        $this->packagesByPrefix[$normPrefix] = [
                            'package' => $name,
                            'version' => $version,
                            'path' => $installPath,
                        ];
                    }
                }
            }
        }
    }

    /**
     * Resolves a newly autoloaded class name to its Composer package metadata,
     * returning a #53 `load` payload the first time that package is observed.
     *
     * @return array<string, mixed>|null
     */
    public function onClassResolved(string $className, string $sessionId): ?array
    {
        $norm = ltrim($className, '\\');
        foreach ($this->packagesByPrefix as $prefix => $meta) {
            if (!str_starts_with($norm, $prefix)) {
                continue;
            }
            $pkg = $meta['package'];
            if (isset($this->emitted[$pkg])) {
                return null;
            }
            $this->emitted[$pkg] = true;
            return [
                'type' => 'load',
                'session' => $sessionId,
                'language' => 'php',
                'ecosystem' => 'Packagist',
                'package' => $pkg,
                'version' => $meta['version'],
                'path' => $meta['path'],
                'first_seen' => gmdate('Y-m-d\TH:i:s\Z'),
            ];
        }
        return null;
    }
}
