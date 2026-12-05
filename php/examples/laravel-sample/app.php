<?php

declare(strict_types=1);

require_once __DIR__ . '/laravel_stub.php';

spl_autoload_register(static function (string $class): void {
    if ($class === 'Acme\\Html\\Sanitizer') {
        require_once __DIR__ . '/vendor/acme/html-sanitizer/src/Sanitizer.php';
    }
});

$step = getenv('SECFOO_CONFORMANCE_STEP') ?: ($argv[1] ?? 'call');
$sentinel = getenv('SECFOO_CONFORMANCE_SENTINEL') ?: 's3cr3t-SENTINEL-73';

switch ($step) {
    case 'call':
        for ($i = 0; $i < 3; $i++) {
            \Acme\Html\Sanitizer::clean('<b>hi</b>');
        }
        break;
    case 'nocall':
        $x = 1 + 1;
        break;
    case 'request':
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/users/8675309?token=' . $sentinel;
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $sentinel;
        \Illuminate\Support\Facades\Route::$active = new \Illuminate\Support\Facades\CurrentRoute('/users/{id}', ['GET']);
        \Acme\Html\Sanitizer::clean($sentinel);
        break;
    case 'slow':
        usleep(150000);
        \Acme\Html\Sanitizer::clean('slow');
        echo "ok\n";
        break;
    case 'loop':
        $n = (int) (getenv('SECFOO_CONFORMANCE_N') ?: ($argv[2] ?? '200000'));
        if ($n <= 0) {
            $n = 200000;
        }
        for ($i = 0; $i < $n; $i++) {
            \Acme\Html\Sanitizer::clean('x');
        }
        echo "ok {$n}\n";
        break;
    default:
        fwrite(STDERR, "unknown step: {$step}\n");
        exit(2);
}
