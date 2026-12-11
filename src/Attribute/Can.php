<?php

declare(strict_types=1);

namespace Sirix\Mezzio\Rbac\Attribute;

use Attribute;
use Sirix\Mezzio\Rbac\Middleware\AuthorizeMiddleware;
use Sirix\Mezzio\Rbac\RbacAttribute;
use Sirix\Mezzio\Routing\Contracts\AggregatingRouteAttributeModifierInterface;

use function array_is_list;
use function is_array;

/**
 * Every #[Can] applying to a route (class-level first, then method-level) is required.
 */
#[Attribute(Attribute::TARGET_CLASS | Attribute::TARGET_METHOD | Attribute::IS_REPEATABLE)]
final readonly class Can implements AggregatingRouteAttributeModifierInterface
{
    /**
     * @param array<int|string, string> $context
     */
    public function __construct(public string $permission, public array $context = []) {}

    public function getMiddleware(): array
    {
        return [];
    }

    /**
     * Legacy single-permission options for consumers without aggregating modifier support.
     */
    public function getDefaults(): array
    {
        return [
            RbacAttribute::Permission->value => $this->permission,
            RbacAttribute::Context->value    => $this->context,
        ];
    }

    public function mergeDefaults(array $defaults): array
    {
        $key         = RbacAttribute::Permissions->value;
        $permissions = $defaults[$key] ?? [];

        if (! is_array($permissions) || ! array_is_list($permissions)) {
            $permissions = [];
        }

        $permissions[] = [
            'permission' => $this->permission,
            'context'    => $this->context,
        ];

        return [
            ...$defaults,
            $key => $permissions,
        ];
    }

    public function getUniqueMiddleware(): array
    {
        return [
            'sirix.rbac.authorize' => AuthorizeMiddleware::class,
        ];
    }
}
