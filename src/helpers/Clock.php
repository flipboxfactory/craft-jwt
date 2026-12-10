<?php

/**
 * @copyright  Copyright (c) Flipbox Digital Limited
 * @license    https://flipboxfactory.com/software/jwt/license
 * @link       https://www.flipboxfactory.com/jwt/organization/
 */

namespace flipbox\craft\jwt\helpers;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;

/**
 * A PSR-20 clock used for token time validation.  Optionally frozen at a fixed unix timestamp.
 *
 * @author Flipbox Factory <hello@flipboxfactory.com>
 * @since 2.0.0
 */
final class Clock implements ClockInterface
{
    public function __construct(private readonly ?int $timestamp = null)
    {
    }

    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('@' . ($this->timestamp ?? time()));
    }
}
