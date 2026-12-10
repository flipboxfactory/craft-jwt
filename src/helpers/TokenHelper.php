<?php

/**
 * @copyright  Copyright (c) Flipbox Digital Limited
 * @license    https://flipboxfactory.com/software/jwt/license
 * @link       https://www.flipboxfactory.com/jwt/organization/
 */

namespace flipbox\craft\jwt\helpers;

use Craft;
use craft\helpers\User;
use flipbox\craft\jwt\Jwt;
use Lcobucci\JWT\Exception as JwtException;
use Lcobucci\JWT\Signer\Key;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use yii\base\InvalidConfigException;
use yii\web\IdentityInterface;

/**
 * @author Flipbox Factory <hello@flipboxfactory.com>
 * @since 1.0.0
 */
class TokenHelper
{
    /**
     * The CSRF claim identifier
     */
    const CLAIM_CSRF = 'csrf';

    /**
     * The Audience claim identifier
     */
    const CLAIM_AUDIENCE = 'aud';

    /**
     * The Issuer claim identifier
     */
    const CLAIM_ISSUER = 'iss';

    /**
     * The Identity claim identifier
     */
    const CLAIM_IDENTITY = 'jti';

    /**
     * Context used when deriving the signing key
     */
    const SIGNING_KEY_INFO = 'flipboxfactory/craft-jwt';

    /**
     * Token purposes.  Each purpose signs with a distinct derived key, so a token issued for one
     * purpose (ex: a route) cannot be used as another (ex: a bearer identity).
     */
    const PURPOSE_IDENTITY = 'identity';
    const PURPOSE_ROUTE = 'route';

    /**
     * @param string $token
     * @param bool $validate
     * @return UnencryptedToken|null
     */
    public static function parse(string $token, bool $validate = true): ?UnencryptedToken
    {
        try {
            $token = Jwt::getInstance()->getParser()->parse($token);
        } catch (JwtException|\RuntimeException|\InvalidArgumentException $e) {
            Jwt::warning("Invalid JWT provided: " . $e->getMessage());
            return null;
        }

        if (!$token instanceof UnencryptedToken) {
            Jwt::warning("Invalid JWT provided: unsupported token type");
            return null;
        }

        if ($validate && !Jwt::getInstance()->validateToken($token)) {
            return null;
        }

        return $token;
    }

    /**
     * The raw secret a token is signed with.  See [[getSigningKey()]] for the key actually used.
     *
     * @param IdentityInterface|null $identity
     * @return string
     */
    public static function getSignatureKey(?IdentityInterface $identity = null): string
    {
        $result = Jwt::getInstance()->getSettings()->getKey();

        if ($identity === null) {
            return $result;
        }

        return $result . '.' . ($identity instanceof User ? $identity->uid : $identity->getId());
    }

    /**
     * The key used to sign and verify tokens.
     *
     * lcobucci/jwt requires HMAC keys to be at least as long as the hash output (64 bytes for HS512), which
     * the Craft security key typically is not.  A fixed length key is derived from the raw secret via HKDF,
     * scoped to the token's purpose.
     *
     * @param IdentityInterface|null $identity
     * @param string $purpose one of the PURPOSE_* constants
     * @return Key
     * @throws InvalidConfigException if no signing secret is configured
     */
    public static function getSigningKey(
        ?IdentityInterface $identity = null,
        string $purpose = self::PURPOSE_IDENTITY
    ): Key {
        if ('' === Jwt::getInstance()->getSettings()->getKey()) {
            throw new InvalidConfigException(
                'JWT tokens cannot be signed without a key. Set the Craft security key or the plugin\'s `key` setting.'
            );
        }

        return InMemory::plainText(
            hash_hkdf('sha512', static::getSignatureKey($identity), 64, self::SIGNING_KEY_INFO . ':' . $purpose)
        );
    }

    /**
     * @param UnencryptedToken $token
     * @return bool
     */
    public static function verifyTokenCsrfClaim(UnencryptedToken $token): bool
    {
        $csrf = $token->claims()->get(self::CLAIM_CSRF);
        if (($csrf !== null && !is_string($csrf)) ||
            false === Craft::$app->getRequest()->validateCsrfToken($csrf)
        ) {
            Jwt::error(sprintf(
                "Unable to verify CSRF Token: %s",
                is_string($csrf) ? $csrf : gettype($csrf)
            ));

            return false;
        }
        return true;
    }

    /**
     * @param UnencryptedToken $token
     * @param IdentityInterface|null $identity
     * @param string $purpose one of the PURPOSE_* constants
     * @return bool
     */
    public static function verifyTokenSignature(
        UnencryptedToken $token,
        ?IdentityInterface $identity = null,
        string $purpose = self::PURPOSE_IDENTITY
    ): bool {
        try {
            $algorithm = $token->headers()->get('alg');
            if (!is_string($algorithm)) {
                Jwt::error("Unable to verify token signature: missing algorithm");
                return false;
            }

            if (false === Jwt::getInstance()->getValidator()->validate(
                $token,
                new SignedWith(
                    Jwt::getInstance()->getSettings()->resolveSigner($algorithm),
                    TokenHelper::getSigningKey($identity, $purpose)
                )
            )) {
                Jwt::error("Unable to verify token signature");
                return false;
            }
            return true;
        } catch (\Exception $e) {
            Jwt::error(sprintf(
                "Exception caught while trying to verify token signature: %s",
                $e->getMessage()
            ));
        }
        return false;
    }

    /**
     * @param UnencryptedToken $token
     * @return bool
     * @throws \craft\errors\SiteNotFoundException
     */
    public static function verifyAudience(UnencryptedToken $token): bool
    {
        $baseUrl = Craft::$app->getSites()->getCurrentSite()->getBaseUrl();
        if ($baseUrl === null || false === $token->isPermittedFor($baseUrl)) {
            Jwt::error(sprintf(
                "Unable to verify audience: %s",
                implode(', ', (array)$token->claims()->get(TokenHelper::CLAIM_AUDIENCE, []))
            ));

            return false;
        }
        return true;
    }

    /**
     * Verify that the issuer is one we can accept from
     *
     * @param UnencryptedToken $token
     * @param array $issuers
     * @return bool
     */
    public static function verifyIssuer(UnencryptedToken $token, array $issuers): bool
    {
        if (false === $token->hasBeenIssuedBy(...array_values(array_map('strval', $issuers)))) {
            $issuer = $token->claims()->get(TokenHelper::CLAIM_ISSUER);
            Jwt::error(sprintf(
                "Unable to verify issuer: %s",
                is_string($issuer) ? $issuer : gettype($issuer)
            ));

            return false;
        }
        return true;
    }
}
