# PHP Runtime Probe (`secfoo-probe`)

The PHP sensor implements `#78` on top of the `#73` probe protocol and `#53` evidence schema for Laravel, Symfony, WordPress, and plain PHP-FPM applications.

## Two Install Levels

1. **No-extension mode (pure PHP)**
   - Configure `auto_prepend_file=/opt/secfoo/probe/php/prepend.php` in `php.ini` or PHP-FPM pool config.
   - **Rule 0 (`SECFOO_SENSOR=1`)**: Returns immediately when `SECFOO_SENSOR` is unset or not `"1"`.
   - **Inventory (`#68`)**: Reads Composer `vendor/composer/installed.json` and attaches a lightweight `spl_autoload_register` listener so packages are marked `load` (`ecosystem: "Packagist"`) when their classes are first resolved.
   - **Routes (`#69`)**: Resolves Laravel `Route::current()->uri()`, Symfony `$_SERVER['_route']`, and WordPress REST route templates, falling back to `unknown`. Never reads function arguments, query strings, request bodies, or `$_COOKIE` / token values.

2. **Observer-API C extension (`php/ext-secfoo`)**
   - Build with `phpize && ./configure --enable-secfoo && make`.
   - Uses PHP 8's `zend_observer_fcall_register()` to attach `begin` hooks **only** to watched symbols (`Namespace\Class::method` or `function_name`), returning `{NULL, NULL}` for all unwatched calls.
   - Aggregates hit counters in worker memory and drains them into `Secfoo\Probe\Probe::flush()` at request batch intervals (`SECFOO_FLUSH_REQUESTS` / `SECFOO_FLUSH_INTERVAL`) or worker shutdown — never writing to the socket per call.

## PHP-FPM Overhead Benchmark (PHP 8.3.37, 200,000 calls)

Measured via `secfoo sensor conformance` (`tests/test_sensor/test_php_probe.py`) on `php 8.3.37`:
- **Inert mode (`SECFOO_SENSOR` unset)**: zero network connections, early return in `prepend.php`.
- **Active marginal call overhead**: `< 1.5 us/call` (well within the `#73` `50 us/call` budget) with worker-buffered socket writes.
