<?php

declare(strict_types=1);

namespace Sirix\Mezzio\Rbac\Middleware;

use Mezzio\Router\RouteResult;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sirix\Mezzio\Rbac\Contract\RequestGuardInterface;
use Sirix\Mezzio\Rbac\Exception\AuthorizationException;
use Sirix\Mezzio\Rbac\RbacAttribute;
use stdClass;

use function end;
use function is_array;
use function is_int;
use function is_string;
use function trim;

final readonly class AuthorizeMiddleware implements MiddlewareInterface
{
    public function __construct(private RequestGuardInterface $requestGuard, private bool $strict = true) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        // Requirements are fully resolved (and validated in strict mode) before any check runs.
        foreach ($this->resolveRequirements($request) as [$permission, $rawContext]) {
            $this->requestGuard->authorize($request, $permission, $this->resolveContext($request, $rawContext));
        }

        return $handler->handle($request);
    }

    /**
     * @return list<array{string, mixed}> permission and raw context pairs, all required
     */
    private function resolveRequirements(ServerRequestInterface $serverRequest): array
    {
        $permission = $this->nonEmptyPermission($serverRequest->getAttribute(RbacAttribute::Permission->value));
        if (null !== $permission) {
            return [[$permission, $this->resolveRawContext($serverRequest, $this->lastListedContext($serverRequest))]];
        }

        $requirements = $this->resolveListedRequirements($serverRequest);
        if ([] !== $requirements) {
            return $requirements;
        }

        $permission = $this->nonEmptyPermission(
            $this->resolveRouteOption($serverRequest, RbacAttribute::Permission->value),
        );
        if (null !== $permission) {
            return [[$permission, $this->resolveRawContext($serverRequest)]];
        }

        if ($this->strict) {
            throw $this->missingMetadata();
        }

        return [];
    }

    /**
     * @return list<array{string, mixed}>
     */
    private function resolveListedRequirements(ServerRequestInterface $serverRequest): array
    {
        $entries = $this->resolveRouteOption($serverRequest, RbacAttribute::Permissions->value);
        if (null === $entries || [] === $entries) {
            return [];
        }

        if (! is_array($entries)) {
            return $this->rejectInvalidMetadata();
        }

        $missing        = new stdClass();
        $requestContext = $serverRequest->getAttribute(RbacAttribute::Context->value, $missing);
        $requirements   = [];
        foreach ($entries as $entry) {
            $permission = is_array($entry) ? $this->nonEmptyPermission($entry['permission'] ?? null) : null;
            if (null === $permission) {
                $this->rejectInvalidMetadata();

                continue;
            }

            $requirements[] = [
                $permission,
                $requestContext !== $missing ? $requestContext : ($entry['context'] ?? []),
            ];
        }

        return $requirements;
    }

    /**
     * Strict mode rejects malformed metadata; permissive mode ignores it.
     *
     * @return array{}
     */
    private function rejectInvalidMetadata(): array
    {
        if ($this->strict) {
            throw $this->missingMetadata();
        }

        return [];
    }

    private function missingMetadata(): AuthorizationException
    {
        return new AuthorizationException(
            permission: '',
            message: 'Authorization metadata is required.',
            publicMessage: 'Forbidden',
        );
    }

    private function resolveRawContext(ServerRequestInterface $serverRequest, mixed $fallback = []): mixed
    {
        $missing = new stdClass();
        $context = $serverRequest->getAttribute(RbacAttribute::Context->value, $missing);

        if ($context !== $missing) {
            return $context;
        }

        return $this->resolveRouteOption($serverRequest, RbacAttribute::Context->value) ?? $fallback;
    }

    /**
     * Context of the last listed entry, matching the last-wins defaults of pre-list #[Can] routes.
     */
    private function lastListedContext(ServerRequestInterface $serverRequest): mixed
    {
        $entries = $this->resolveRouteOption($serverRequest, RbacAttribute::Permissions->value);
        if (! is_array($entries) || [] === $entries) {
            return [];
        }

        $entry = end($entries);

        return is_array($entry) ? $entry['context'] ?? [] : [];
    }

    private function resolveRouteOption(ServerRequestInterface $serverRequest, string $key): mixed
    {
        $routeResult = $serverRequest->getAttribute(RouteResult::class);
        if (! $routeResult instanceof RouteResult || ! $routeResult->isSuccess()) {
            return null;
        }

        $route = $routeResult->getMatchedRoute();
        if (false === $route) {
            return null;
        }

        return $route->getOptions()[$key] ?? null;
    }

    private function nonEmptyPermission(mixed $permission): ?string
    {
        if (! is_string($permission)) {
            return null;
        }

        $permission = trim($permission);

        return '' === $permission ? null : $permission;
    }

    /**
     * @return array<string, mixed>
     */
    private function resolveContext(ServerRequestInterface $serverRequest, mixed $rawContext): array
    {
        if (! is_array($rawContext)) {
            return [];
        }

        $context = [];

        foreach ($rawContext as $key => $attribute) {
            if (! is_string($attribute)) {
                continue;
            }

            if ('' === $attribute) {
                continue;
            }

            $contextKey           = is_int($key) ? $attribute : $key;
            $context[$contextKey] = $serverRequest->getAttribute($attribute);
        }

        return $context;
    }
}
