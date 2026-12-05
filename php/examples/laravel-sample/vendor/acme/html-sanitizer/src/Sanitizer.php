<?php

declare(strict_types=1);

namespace Acme\Html;

final class Sanitizer
{
    public static function clean(string $input): string
    {
        if (class_exists(\Secfoo\Probe\Probe::class, false)) {
            $probe = \Secfoo\Probe\Probe::instance();
            if ($probe !== null) {
                $probe->hit('Acme\\Html\\Sanitizer::clean');
            }
        }
        return strip_tags($input);
    }
}
