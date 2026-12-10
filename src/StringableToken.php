<?php

/**
 * @copyright  Copyright (c) Flipbox Digital Limited
 * @license    https://flipboxfactory.com/software/jwt/license
 * @link       https://www.flipboxfactory.com/jwt/organization/
 */

namespace flipbox\craft\jwt;

use DateTimeInterface;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\Token\Signature;
use Lcobucci\JWT\UnencryptedToken;
use Stringable;

/**
 * Wraps an issued token so it can be cast to a string, which lcobucci/jwt v5 tokens no longer support.
 * This keeps template usage such as `{{ craft.jwt.identity.issue(currentUser) }}` working.
 *
 * @author Flipbox Factory <hello@flipboxfactory.com>
 * @since 2.0.0
 */
final class StringableToken implements UnencryptedToken, Stringable
{
    public function __construct(private readonly UnencryptedToken $token)
    {
    }

    /**
     * The underlying lcobucci/jwt token
     */
    public function getToken(): UnencryptedToken
    {
        return $this->token;
    }

    public function headers(): DataSet
    {
        return $this->token->headers();
    }

    public function claims(): DataSet
    {
        return $this->token->claims();
    }

    public function signature(): Signature
    {
        return $this->token->signature();
    }

    public function payload(): string
    {
        return $this->token->payload();
    }

    public function isPermittedFor(string $audience): bool
    {
        return $this->token->isPermittedFor($audience);
    }

    public function isIdentifiedBy(string $id): bool
    {
        return $this->token->isIdentifiedBy($id);
    }

    public function isRelatedTo(string $subject): bool
    {
        return $this->token->isRelatedTo($subject);
    }

    public function hasBeenIssuedBy(string ...$issuers): bool
    {
        return $this->token->hasBeenIssuedBy(...$issuers);
    }

    public function hasBeenIssuedBefore(DateTimeInterface $now): bool
    {
        return $this->token->hasBeenIssuedBefore($now);
    }

    public function isMinimumTimeBefore(DateTimeInterface $now): bool
    {
        return $this->token->isMinimumTimeBefore($now);
    }

    public function isExpired(DateTimeInterface $now): bool
    {
        return $this->token->isExpired($now);
    }

    public function toString(): string
    {
        return $this->token->toString();
    }

    public function __toString(): string
    {
        return $this->token->toString();
    }
}
