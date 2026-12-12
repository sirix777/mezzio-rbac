# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2.0] - 2026-12-12

### Fixed
- Repeated `#[Can]` attributes, and `#[Can]` on both a class and its method, silently enforced only the
  last permission. Every applicable `#[Can]` is now required, and `AuthorizeMiddleware` runs once per route.
  **Upgrade note:** routes compiled into a `sirix/mezzio-routing-attributes` route cache before this release keep
  the old last-wins metadata. Re-warm the cache (`routing-attributes:cache:warmup`) or change `cache.release`
  when deploying this version.
  When a `sirix.rbac.permission` request attribute replaces listed permissions, the context still falls back to the
  last `#[Can]`'s context, as before.

### Added
- `RbacAttribute::Permissions` route option (`sirix.rbac.permissions`): a list of
  `['permission' => string, 'context' => array]` entries that are all required. It takes precedence over
  the single `sirix.rbac.permission` option and can be set on manually configured routes.

### Changed
- `#[Can]` implements `AggregatingRouteAttributeModifierInterface` and contributes `AuthorizeMiddleware` as unique
  middleware under `sirix.rbac.authorize`; `getMiddleware()` now returns an empty list. A route integration other
  than `sirix/mezzio-routing-attributes` that reads only `getMiddleware()` no longer adds authorization; see the
  README migration note.
- Requires `sirix/mezzio-routing-contracts` `^1.2.1`; conflicts with `sirix/mezzio-routing-attributes` `<1.4`.
- Development: dropped Rector's `SetList::NAMING` from `rector.php`; Rector 2.9 removed the set.

### Deprecated
- `CanAttributeExtractor`: its lookup, where method attributes replace class attributes, does not match
  route authorization semantics. It will be removed in 3.0.

## [2.1.0] - 2026-11-22

### Added
- PHP 8.6 support.

### Changed
- `mezzio/mezzio-router` constraint is now `^3.17 || ^4.1`: 3.15 and 3.16 allow
  no supported PHP version. On PHP 8.6, 4.3+ is required.
- Development tooling: PHPUnit `^12.5`; mocks without expectations are now
  stubs, and mocks that check arguments with `with()` now declare
  `atLeastOnce()`. Rector targets PHP 8.3 (`UP_TO_PHP_83`) without the
  `EARLY_RETURN` set; PHP CS Fixer uses `@PHP8x3Migration`. CI runs PHP 8.3–8.6;
  the coverage job runs on PHP 8.3 and its statement-coverage threshold is
  raised from 93.87% to 99.5%.
- Added tests for the container-built `Guard` and `ActorProviderInterface`
  (including the guest role), invalid `AuthorizeMiddleware` context
  definitions, the handler not running when authorization fails, wildcards not
  matching the bare prefix or spanning several segments, blank roles in
  `associate()`, actors without `getRoles()` and method-level `#[Can]` caching.

### Removed
- PHP 8.2 support. The supported window is now PHP 8.3–8.6.

## [2.0.0] - 2026-08-13

### Security
- `AuthorizeMiddleware` now rejects requests without resolved authorization metadata by default. Set `rbac.authorize_middleware.strict` to `false` only for deliberately permissive pipelines.

### Changed
- Expanded the supported `sirix/container-resolver` constraint from `^0.2` to `^0.2 || ^1.0`.
- Permission identifiers and patterns now reject empty segments, whitespace, partial wildcards, and wildcards in requested permissions. Validate existing configuration before upgrading.
- Equal-specificity associations are resolved by their priority independently of custom store ordering. Custom `PermissionStoreInterface` implementations must return associations for the requested role only and use unique priorities; invalid store data now raises `LogicException`.
- Specificity is now derived from the permission pattern as an ordered segment pair. `PermissionMatcher::specificity()` now returns that pair; `PermissionAssociationInterface::getSpecificity()` and the corresponding `PermissionAssociation` constructor argument were removed.

### Upgrade Notes
- This is a major release: authorization middleware is fail-closed by default, permission syntax is stricter, and custom permission stores are validated at the trust boundary.
- Update calls to `PermissionMatcher::specificity()` to use its `{exactSegments, segmentCount}` result, and update custom `PermissionAssociation` implementations and constructors to remove persisted specificity.

## [1.0.1] - 2026-08-12

### Changed
- Updated `sirix/container-resolver` dependency constraint from `^0.1.1` to `^0.2`.

## [1.0.0] - 2026-06-02

### Added
- Added request-aware authorization through `RequestGuardInterface` and `RequestGuard`.
- Added request actor resolution through `RequestActorProviderInterface` and `RequestAttributeActorProvider`.
- Added `GenericActorAdapter` for authentication-like actors that expose `getRoles()`.
- Added a shared `AuthorizationEvaluator` used by both `Guard` and `RequestGuard`.
- Added `PermissionLookupInterface` as the read-only permission association lookup contract used by authorization internals.
- Added regression coverage for real `ServiceManager` wiring, shared permission state between read/write contracts, and multi-role authorization evaluation.

### Changed
- Factories now use `sirix/container-resolver` for strict service and configuration validation.
- `AuthorizeMiddleware` now uses `RequestGuardInterface` so HTTP authorization uses the current request actor.
- `AuthorizeMiddleware` now resolves RBAC metadata from request attributes first and matched route options second.
- Renamed the read-only permission lookup contract from `PermissionMapInterface` to `PermissionLookupInterface`.
- Updated routing integration dependencies to the stable `sirix/mezzio-routing-contracts:^1.0` and `sirix/mezzio-routing-attributes:^1.0` line.
- Moved `mezzio/mezzio-router` to runtime dependencies because `AuthorizeMiddleware` reads `RouteResult` metadata.
- Removed pre-1.0 stability metadata from `composer.json`.
- Updated README for stable request-aware HTTP authorization and `sirix/mezzio-authentication` integration.

### Fixed
- Fixed `#[Can]` authorization being skipped when permission metadata is stored in Mezzio route options.
- Fixed HTTP authorization using a container/static/guest actor instead of the actor stored on the current request.
- Fixed `ConfigProvider` so `PermissionStoreInterface` resolves to the invokable in-memory store instead of being treated as a factory.
- Fixed permission lookup wiring so `PermissionLookupInterface` aliases the same service instance as `PermissionsInterface`, preserving permissions registered through the write API.

### Upgrade Notes
- If you instantiate `AuthorizeMiddleware` manually, inject `RequestGuardInterface` instead of `GuardInterface`.
- `GuardInterface` remains available for non-HTTP authorization and keeps request-independent semantics.
- If you referenced `PermissionMapInterface` directly, update it to `PermissionLookupInterface`.

## [0.1.2] - 2026-05-11

### Fixed
- Fixed alias in `ConfigProvider` where `PermissionsInterface` was incorrectly aliased to `Permissions`.

### Changed
- Added badges for version, downloads, license, and PHP requirements to `README.md`.
- Added MIT license file.

## [0.1.1] - 2026-05-09

### Changed
- Updated `RouteAttributeModifierInterface` import to use `sirix/mezzio-routing-contracts` package instead of `sirix/mezzio-routing-attributes`.

## [0.1.0] - 2026-05-08

### Added
- Initial release of the RBAC authorization package for Mezzio.
- `Guard` for checking permissions with `allows()`, `denies()`, and `authorize()`.
- Support for dot-notation permissions (e.g., `posts.read`).
- Greedy wildcard matching for terminal `*` (e.g., `admin.*` matches `admin.users.delete`).
- "Allow wins over Deny" conflict resolution policy for actors with multiple roles.
- `AuthorizeMiddleware` for PSR-15 compliant request authorization.
- `#[Can]` attribute for optional integration with `sirix/mezzio-routing-attributes`.
- Extensible `ActorProviderInterface`, `PermissionStoreInterface`, and `RuleInterface`.
- Built-in `AllowRule` and `ForbidRule`.
- `InMemoryPermissionStore` for configuration-based or test usage.
- `RuleResolver` with PSR-11 container support and automatic instantiation.
