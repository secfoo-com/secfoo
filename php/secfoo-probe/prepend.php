<?php

declare(strict_types=1);

if (getenv('SECFOO_SENSOR') !== '1') {
    return;
}

require_once __DIR__ . '/src/Config.php';
require_once __DIR__ . '/src/RouteResolver.php';
require_once __DIR__ . '/src/ComposerInventory.php';
require_once __DIR__ . '/src/Transport.php';
require_once __DIR__ . '/src/Probe.php';

\Secfoo\Probe\Probe::start();
