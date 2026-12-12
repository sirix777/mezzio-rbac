<?php

declare(strict_types=1);

namespace SirixTest\Mezzio\Rbac\Attribute;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sirix\Mezzio\Rbac\Attribute\Can;
use Sirix\Mezzio\Rbac\Middleware\AuthorizeMiddleware;
use Sirix\Mezzio\Rbac\RbacAttribute;
use Sirix\Mezzio\Routing\Contracts\AggregatingRouteAttributeModifierInterface;

final class CanTest extends TestCase
{
    #[Test]
    public function implementsAggregatingRouteAttributeModifierInterface(): void
    {
        self::assertInstanceOf(AggregatingRouteAttributeModifierInterface::class, new Can('posts.read'));
    }

    #[Test]
    public function contributesNoOrdinaryMiddleware(): void
    {
        self::assertSame([], (new Can('posts.read'))->getMiddleware());
    }

    #[Test]
    public function contributesAuthorizeMiddlewareUnderStableKey(): void
    {
        self::assertSame(
            [
                'sirix.rbac.authorize' => AuthorizeMiddleware::class,
            ],
            (new Can('posts.read'))->getUniqueMiddleware(),
        );
    }

    #[Test]
    public function returnsDefaults(): void
    {
        $can = new Can('posts.update', [
            'post' => 'id',
        ]);
        $defaults = $can->getDefaults();

        self::assertArrayHasKey(RbacAttribute::Permission->value, $defaults);
        self::assertSame('posts.update', $defaults[RbacAttribute::Permission->value]);

        self::assertArrayHasKey(RbacAttribute::Context->value, $defaults);
        self::assertSame([
            'post' => 'id',
        ], $defaults[RbacAttribute::Context->value]);
    }

    #[Test]
    public function mergeDefaultsStartsListAndKeepsOtherDefaults(): void
    {
        $defaults = (new Can('posts.update', [
            'post' => 'id',
        ]))->mergeDefaults([
            'foo' => 'bar',
        ]);

        self::assertSame([
            'foo'                    => 'bar',
            'sirix.rbac.permissions' => [
                [
                    'permission' => 'posts.update',
                    'context'    => [
                        'post' => 'id',
                    ],
                ],
            ],
        ], $defaults);
    }

    #[Test]
    public function mergeDefaultsAppendsToExistingList(): void
    {
        $defaults = (new Can('a'))->mergeDefaults([]);
        $defaults = (new Can('b', [
            'x' => 'y',
        ]))->mergeDefaults($defaults);

        self::assertSame([
            [
                'permission' => 'a',
                'context'    => [],
            ],
            [
                'permission' => 'b',
                'context'    => [
                    'x' => 'y',
                ],
            ],
        ], $defaults[RbacAttribute::Permissions->value]);
    }

    #[Test]
    public function mergeDefaultsReplacesNonListValue(): void
    {
        $defaults = (new Can('a'))->mergeDefaults([
            'sirix.rbac.permissions' => 'garbage',
        ]);

        self::assertSame(
            [[
                'permission' => 'a',
                'context'    => [],
            ]],
            $defaults['sirix.rbac.permissions'],
        );
    }
}
