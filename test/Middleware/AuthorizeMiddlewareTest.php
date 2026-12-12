<?php

declare(strict_types=1);

namespace SirixTest\Mezzio\Rbac\Middleware;

use Mezzio\Router\RouteResult;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sirix\Mezzio\Rbac\Contract\RequestGuardInterface;
use Sirix\Mezzio\Rbac\Exception\AuthorizationException;
use Sirix\Mezzio\Rbac\Middleware\AuthorizeMiddleware;
use Sirix\Mezzio\Rbac\RbacAttribute;

use function array_key_exists;

final class AuthorizeMiddlewareTest extends TestCase
{
    use RouteResultFactoryTrait;

    #[Test]
    public function permissiveModePassesThroughWhenNoPermissionAttributeOrRouteOption(): void
    {
        $guard   = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $response            = $this->createStub(ResponseInterface::class);
        $request             = $this->request();
        $authorizeMiddleware = new AuthorizeMiddleware($guard, false);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function authorizesWhenPermissionAttributePresent(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'posts.read',
            RbacAttribute::Context->value    => [],
        ]);

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.read', []);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function authorizesWhenPermissionRouteOptionPresent(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permission->value => 'admin.access',
            RbacAttribute::Context->value    => [],
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'admin.access', []);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function requestAttributePermissionWinsOverRouteOptionPermission(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'posts.read',
            RbacAttribute::Context->value    => [],
        ], $this->routeResult([
            RbacAttribute::Permission->value => 'admin.access',
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.read', []);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function fallsBackToRouteOptionWhenRequestPermissionAttributeIsEmpty(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => '   ',
        ], $this->routeResult([
            RbacAttribute::Permission->value => 'admin.access',
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'admin.access', []);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function fallsBackToRouteOptionWhenRequestPermissionAttributeIsNotAString(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => false,
        ], $this->routeResult([
            RbacAttribute::Permission->value => 'admin.access',
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'admin.access', []);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function throwsOnAuthorizationFailure(): void
    {
        $guard = $this->createStub(RequestGuardInterface::class);
        $guard->method('authorize')->willThrowException(new AuthorizationException('posts.delete'));

        $request = $this->request([
            RbacAttribute::Permission->value => 'posts.delete',
            RbacAttribute::Context->value    => [],
        ]);

        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $this->expectException(AuthorizationException::class);

        (new AuthorizeMiddleware($guard))->process($request, $handler);
    }

    #[Test]
    public function resolvesContextFromRequestAttributes(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'posts.update',
            RbacAttribute::Context->value    => [
                'postId' => 'id',
            ],
            'id'                             => '123',
        ]);

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.update', [
            'postId' => '123',
        ]);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function resolvesContextFromRouteOptions(): void
    {
        $request = $this->request([
            'id' => '123',
        ], $this->routeResult([
            RbacAttribute::Permission->value => 'posts.update',
            RbacAttribute::Context->value    => [
                'postId' => 'id',
            ],
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.update', [
            'postId' => '123',
        ]);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function requestAttributeContextWinsOverRouteOptionContext(): void
    {
        $request = $this->request([
            RbacAttribute::Context->value => [
                'postId' => 'request_id',
            ],
            'request_id'                  => 'request-id',
            'route_id'                    => 'route-id',
        ], $this->routeResult([
            RbacAttribute::Permission->value => 'posts.update',
            RbacAttribute::Context->value    => [
                'postId' => 'route_id',
            ],
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.update', [
            'postId' => 'request-id',
        ]);

        $response            = $this->createStub(ResponseInterface::class);
        $authorizeMiddleware = new AuthorizeMiddleware($guard);

        self::assertSame($response, $authorizeMiddleware->process($request, $this->handlerReturning($response)));
    }

    #[Test]
    public function rejectsEmptyPermissionStringWithoutRouteOptionByDefault(): void
    {
        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $request = $this->request([
            RbacAttribute::Permission->value => '',
        ]);

        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $this->expectException(AuthorizationException::class);

        (new AuthorizeMiddleware($guard))->process($request, $handler);
    }

    #[Test]
    public function strictModeRejectsMissingAuthorizationMetadata(): void
    {
        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $this->expectException(AuthorizationException::class);

        (new AuthorizeMiddleware($guard, true))->process($this->request(), $handler);
    }

    #[Test]
    public function strictModeDoesNotExposeMetadataFailureToTheClient(): void
    {
        $guard   = $this->createStub(RequestGuardInterface::class);
        $handler = $this->createStub(RequestHandlerInterface::class);

        try {
            (new AuthorizeMiddleware($guard, true))->process($this->request(), $handler);
            self::fail('Expected strict authorization to reject missing metadata.');
        } catch (AuthorizationException $exception) {
            self::assertSame('Authorization metadata is required.', $exception->getMessage());
            self::assertSame('Forbidden', $exception->getPublicMessage());
        }
    }

    #[Test]
    public function strictModeRejectsFailedRouteResultWithoutPermissionMetadata(): void
    {
        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $this->expectException(AuthorizationException::class);

        (new AuthorizeMiddleware($guard, true))->process(
            $this->request([], RouteResult::fromRouteFailure(null)),
            $handler,
        );
    }

    #[Test]
    public function ignoresInvalidContextDefinitions(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'posts.update',
            RbacAttribute::Context->value    => [
                'postId' => 'id',
                'blank'  => '',
                'number' => 42,
            ],
            'id'                             => '123',
        ]);

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.update', [
            'postId' => '123',
        ]);

        (new AuthorizeMiddleware($guard))->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)));
    }

    #[Test]
    public function treatsANonArrayContextAsEmpty(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'posts.update',
            RbacAttribute::Context->value    => 'id',
        ]);

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::once())->method('authorize')->with($request, 'posts.update', []);

        (new AuthorizeMiddleware($guard))->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)));
    }

    #[Test]
    public function authorizesEveryListedPermissionInOrder(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [],
                ],
                [
                    'permission' => 'b',
                    'context'    => [],
                ],
            ],
        ]));

        $calls    = [];
        $response = $this->createStub(ResponseInterface::class);

        self::assertSame(
            $response,
            (new AuthorizeMiddleware($this->recordingGuard($calls)))->process($request, $this->handlerReturning($response)),
        );
        self::assertSame([['a', []], ['b', []]], $calls);
    }

    #[Test]
    public function stopsAtFirstDeniedListedPermission(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [],
                ],
                [
                    'permission' => 'b',
                    'context'    => [],
                ],
                [
                    'permission' => 'c',
                    'context'    => [],
                ],
            ],
        ]));

        $calls = [];
        $guard = $this->recordingGuard($calls, 'b');

        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        try {
            (new AuthorizeMiddleware($guard))->process($request, $handler);
            self::fail('Expected AuthorizationException.');
        } catch (AuthorizationException $authorizationException) {
            self::assertSame('b', $authorizationException->getPermission());
        }

        self::assertSame([['a', []], ['b', []]], $calls);
    }

    #[Test]
    public function resolvesContextPerListedPermission(): void
    {
        $request = $this->request([
            'id' => '7',
        ], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [
                        'postId' => 'id',
                    ],
                ],
                [
                    'permission' => 'b',
                    'context'    => [],
                ],
            ],
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls)))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([[
            'a', [
                'postId' => '7',
            ]], ['b', []]], $calls);
    }

    #[Test]
    public function requestAttributeContextOverridesEveryListedContext(): void
    {
        $request = $this->request([
            RbacAttribute::Context->value => [
                'k' => 'id',
            ],
            'id'                          => '7',
        ], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [
                        'postId' => 'id',
                    ],
                ],
                [
                    'permission' => 'b',
                    'context'    => [],
                ],
            ],
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls)))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([[
            'a', [
                'k' => '7',
            ]], [
                'b', [
                    'k' => '7',
                ]]], $calls);
    }

    #[Test]
    public function requestAttributePermissionReplacesListedPermissions(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'x',
        ], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [],
                ],
            ],
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls)))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([['x', []]], $calls);
    }

    #[Test]
    public function requestAttributePermissionKeepsLastListedContext(): void
    {
        $request = $this->request([
            RbacAttribute::Permission->value => 'x',
            'id'                             => 42,
        ], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [
                        'ignored' => 'id',
                    ],
                ],
                [
                    'permission' => 'b',
                    'context'    => [
                        'orderId' => 'id',
                    ],
                ],
            ],
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls)))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([['x', [
            'orderId' => 42,
        ]]], $calls);
    }

    #[Test]
    public function listWinsOverLegacySingleRouteOption(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'a',
                    'context'    => [],
                ],
            ],
            RbacAttribute::Permission->value  => 'legacy',
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls)))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([['a', []]], $calls);
    }

    #[Test]
    public function emptyListFallsBackToLegacyRouteOption(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [],
            RbacAttribute::Permission->value  => 'legacy',
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls)))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([['legacy', []]], $calls);
    }

    #[Test]
    #[DataProvider('invalidListEntries')]
    public function strictModeRejectsListWithInvalidEntryBeforeAnyCheck(mixed $invalidEntry): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [
                [
                    'permission' => 'ok',
                    'context'    => [],
                ],
                $invalidEntry,
            ],
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $this->expectException(AuthorizationException::class);
        $this->expectExceptionMessage('Authorization metadata is required.');

        (new AuthorizeMiddleware($guard))->process($request, $handler);
    }

    #[Test]
    public function strictModeRejectsNonArrayPermissionsOption(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => 'a',
            RbacAttribute::Permission->value  => 'legacy',
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $this->expectException(AuthorizationException::class);
        $this->expectExceptionMessage('Authorization metadata is required.');

        (new AuthorizeMiddleware($guard))->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)));
    }

    #[Test]
    #[DataProvider('invalidListEntries')]
    public function permissiveModeSkipsInvalidEntries(mixed $invalidEntry): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [
                $invalidEntry,
                [
                    'permission' => 'ok',
                    'context'    => [],
                ],
            ],
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls), false))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([['ok', []]], $calls);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function invalidListEntries(): iterable
    {
        yield 'not an array' => ['a'];

        yield 'empty array' => [[]];

        yield 'empty permission' => [[
            'permission' => '',
        ]];

        yield 'whitespace permission' => [[
            'permission' => '   ',
        ]];

        yield 'non-string permission' => [[
            'permission' => 5,
        ]];
    }

    #[Test]
    public function permissiveModeFallsBackToLegacyWhenAllEntriesInvalid(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => [[
                'permission' => '',
            ], 'a'],
            RbacAttribute::Permission->value  => 'legacy',
        ]));

        $calls = [];
        (new AuthorizeMiddleware($this->recordingGuard($calls), false))
            ->process($request, $this->handlerReturning($this->createStub(ResponseInterface::class)))
        ;

        self::assertSame([['legacy', []]], $calls);
    }

    #[Test]
    public function permissiveModePassesThroughWhenAllEntriesInvalidAndNoLegacyOption(): void
    {
        $request = $this->request([], $this->routeResult([
            RbacAttribute::Permissions->value => 'a',
        ]));

        $guard = $this->createMock(RequestGuardInterface::class);
        $guard->expects(self::never())->method('authorize');

        $response = $this->createStub(ResponseInterface::class);

        self::assertSame(
            $response,
            (new AuthorizeMiddleware($guard, false))->process($request, $this->handlerReturning($response)),
        );
    }

    /**
     * @param list<array{string, array<string, mixed>}> $calls
     */
    private function recordingGuard(array &$calls, ?string $deniedPermission = null): RequestGuardInterface
    {
        $guard = $this->createStub(RequestGuardInterface::class);
        $guard->method('authorize')
            ->willReturnCallback(static function(
                ServerRequestInterface $request,
                string $permission,
                array $context = [],
            ) use (&$calls, $deniedPermission): void {
                $calls[] = [$permission, $context];

                if ($permission === $deniedPermission) {
                    throw new AuthorizationException($permission);
                }
            })
        ;

        return $guard;
    }

    /**
     * @param array<string, mixed> $attributes
     */
    private function request(array $attributes = [], ?RouteResult $routeResult = null): ServerRequestInterface
    {
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getAttribute')
            ->willReturnCallback(static function(string $name, mixed $default = null) use ($attributes, $routeResult): mixed {
                if (array_key_exists($name, $attributes)) {
                    return $attributes[$name];
                }

                if (RouteResult::class === $name) {
                    return $routeResult ?? $default;
                }

                return $default;
            })
        ;

        return $request;
    }

    private function handlerReturning(ResponseInterface $response): RequestHandlerInterface
    {
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn($response);

        return $handler;
    }
}
