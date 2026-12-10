Changelog
=========

## 2.0.0 - Unreleased
> {warning} Tokens issued by 1.x will no longer verify after upgrading; they must be re-issued.  Tokens are short-lived by default, so this typically resolves itself within a session.

### Changed
- Requires Craft CMS 5 and PHP 8.2+.
- Requires `lcobucci/jwt` ^5.0 (Craft 5 requires it via `league/oauth2-server`, which conflicted with this plugin's `^3.0` requirement).
- `Identity::issue()` and `Route::issue()` return a `StringableToken` (an `Lcobucci\JWT\UnencryptedToken` that can still be cast to a string / output in Twig).
- `Jwt::getBuilder()` and `Jwt::getParser()` no longer accept arguments and return the lcobucci/jwt v5 `Builder` / `Parser`.
- Token helpers and services type against `Lcobucci\JWT\UnencryptedToken`; use `$token->claims()->get()` in place of `getClaim()`.
- Signing keys are now derived (HKDF-SHA512) from the configured key, as lcobucci/jwt v5 rejects HMAC keys shorter than the hash output (64 bytes for HS512).
- Identity and route tokens are signed with separate derived keys, so a route token can no longer be used as a bearer identity token (or vice versa).
- Issuing a token now throws an `InvalidConfigException` if no signing key is configured (empty Craft security key and no plugin `key`); verification fails instead of crashing.

### Security
- Route claims are unserialized with `allowed_classes => false`, so a token can never instantiate PHP objects.

### Added
- `Jwt::getValidator()`
- `TokenHelper::getSigningKey()`
- `TokenHelper::PURPOSE_IDENTITY` / `TokenHelper::PURPOSE_ROUTE`; `TokenHelper::verifyTokenSignature()` accepts an optional `$purpose` (defaults to identity).

### Removed
- `Jwt::getValidationData()`; use `Jwt::validateToken()` or `Jwt::getValidator()`.

## 1.1.0 - 2022-01-14
### Added
- JWT filter can accommodate various header patterns.


## 1.0.1 - 2019-10-15
### Fixed
- URL settings would throw an exception if Craft was not specifying a `baseUrl`.

### Changed
- Default identity token expiration duration is set to a default value if the Craft session duration is set to zero.

## 1.0.0 - 2019-09-30
> {warning} The 'SelfConsumable' service class has been renamed to 'Identity'.  Please change any references in your Plugins, Module or TWIG - such as `craft.jwt.selfConsumable.*` to `craft.jwt.identity.*`

### Added
- Route token handling, you can create and execute a route based on a jwt token

### Changed
- `SelfConsumable` service class was renamed to `Identity`
- The Authentication filter no longer performs a full login unless explicitly told to

## 1.0.0-rc.5 - 2018-10-29
### Fixed
- JwtHttpBearerAuth behavior was evaluating the incorrect 'active' status.

## 1.0.0-rc.4 - 2018-08-19
### Changed
- Self consumable service will now return a token even when a user is not logged in.

### Removed
- `Settings::$tokenDuration` has been deprecated.  Use `Settings::getSelfConsumableTokenDurationn()`

## 1.0.0-rc.3 - 2018-05-16
### Fixed
- Exception when 'Authorization Bearer' was the only header value passed (no token)

## 1.0.0-rc.2 - 2018-03-21
### Changed
- Authorization server name to SelfConsumable as it's targeted and more appropriate

### Added
- Logging to SelfConsumable verifications
- Issuer, Audience verifications
- Settings for SelfConsumable verifications

## 1.0.0-rc.1 - 2018-03-20
### Added
- icons

## 1.0.0-rc - 2018-03-20
Initial release.
