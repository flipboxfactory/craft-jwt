Changelog
=========

## 5.0.2 - 2026-12-10
### Fixed
- Fatal error validating tokens when `lcobucci/clock` isn't installed (lcobucci/jwt 5 no longer requires it); it is now a declared dependency.
- Route tokens issued on behalf of a user lost their `sub` claim under lcobucci/jwt 5's immutable builder.
- Fatal error signing tokens with lcobucci/jwt 5 when the key is shorter than the algorithm requires (ex: route tokens without a user and a 32 character security key with HS512). A key of sufficient length is now derived; keys that were already long enough are unchanged, so existing tokens remain valid.
- Issuing a token without a configured key now throws an `InvalidConfigException` instead of signing with a guessable key.

### Security
- Route claims are unserialized with `allowed_classes => false`, so a token can never instantiate PHP objects.

## 5.0.1 - 2025-11-10
### Fixed
- Throwing an exception if an identity token is requested without being logged in
- Setting model typings

## 5.0.0 - 2025-10-30
### Added
- Support for Craft v5

### Changed
- Updated underlying JWT package
- Removed `JWT::getValidationData` as the underlying package no longer supports it
- Removed `JWT::validateToken` as the underlying validation has changed
- Getting a token via twig now requires `toString()` Ex: `{{ craft.jwt.identity.issue.toString() }}`

### Removed
- Deprecated `SelfConsumable` service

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
