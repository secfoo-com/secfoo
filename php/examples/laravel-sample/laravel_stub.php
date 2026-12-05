<?php

declare(strict_types=1);

namespace Illuminate\Support\Facades;

final class CurrentRoute
{
    private string $uri;
    /** @var list<string> */
    private array $methods;

    /**
     * @param list<string> $methods
     */
    public function __construct(string $uri, array $methods = ['GET'])
    {
        $this->uri = $uri;
        $this->methods = $methods;
    }

    public function uri(): string
    {
        return $this->uri;
    }

    /**
     * @return list<string>
     */
    public function methods(): array
    {
        return $this->methods;
    }
}

final class Route
{
    public static ?CurrentRoute $active = null;

    public static function current(): ?CurrentRoute
    {
        return self::$active;
    }
}
