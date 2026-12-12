<?php

declare(strict_types=1);

namespace SirixTest\Mezzio\Rbac\Integration;

use Laminas\ServiceManager\ServiceManager;
use Mezzio\Router\Route;
use Mezzio\Router\RouteCollector;
use Mezzio\Router\RouterInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sirix\Mezzio\Rbac\Middleware\AuthorizeMiddleware;
use Sirix\Mezzio\Rbac\RbacAttribute;
use Sirix\Mezzio\Routing\Attributes\AttributeRouteProvider;
use Sirix\Mezzio\Routing\Attributes\Command\ConsoleRegistrationPolicy;
use Sirix\Mezzio\Routing\Attributes\ConfigProvider;
use Sirix\Mezzio\Routing\Attributes\RouteMiddlewareDisplay;
use SirixTest\Mezzio\Rbac\TestAsset\ClassAndMethodCanRouteHandler;
use SirixTest\Mezzio\Rbac\TestAsset\RepeatedCanHandler;

use function bin2hex;
use function is_file;
use function random_bytes;
use function substr_count;
use function sys_get_temp_dir;
use function unlink;

final class RoutingAttributesIntegrationTest extends TestCase
{
    private string $cacheFile;

    protected function setUp(): void
    {
        $this->cacheFile = sys_get_temp_dir() . '/rbac-routes-' . bin2hex(random_bytes(8)) . '.php';
    }

    protected function tearDown(): void
    {
        if (is_file($this->cacheFile)) {
            unlink($this->cacheFile);
        }
    }

    #[Test]
    #[DataProvider('cacheModes')]
    public function repeatedCanListsEveryPermission(bool $compiled): void
    {
        self::assertSame([
            [
                'permission' => 'orders.view',
                'context'    => [],
            ],
            [
                'permission' => 'orders.export',
                'context'    => [
                    'orderId' => 'id',
                ],
            ],
        ], $this->routeOptions('repeated', $compiled)[RbacAttribute::Permissions->value]);
    }

    #[Test]
    #[DataProvider('cacheModes')]
    public function classAndMethodCanListsBothClassFirst(bool $compiled): void
    {
        self::assertSame([
            [
                'permission' => 'admin.access',
                'context'    => [],
            ],
            [
                'permission' => 'orders.view',
                'context'    => [],
            ],
        ], $this->routeOptions('admin.orders', $compiled)[RbacAttribute::Permissions->value]);
    }

    #[Test]
    #[DataProvider('cacheModes')]
    public function pipelineContainsOneAuthorizeMiddleware(bool $compiled): void
    {
        foreach (['repeated', 'admin.orders'] as $routeName) {
            $display = $this->routeOptions($routeName, $compiled)[RouteMiddlewareDisplay::ROUTE_OPTION_MIDDLEWARE_DISPLAY];

            self::assertIsString($display);
            self::assertSame(1, substr_count($display, AuthorizeMiddleware::class), $routeName);
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function cacheModes(): iterable
    {
        yield 'uncached' => [false];

        yield 'compiled' => [true];
    }

    /**
     * @return array<string, mixed>
     */
    private function routeOptions(string $routeName, bool $compiled): array
    {
        $routes = $this->registerRoutes($compiled);

        if ($compiled) {
            self::assertFileExists($this->cacheFile);
            // A fresh container must register the routes from the compiled artifact.
            $routes = $this->registerRoutes($compiled);
        }

        foreach ($routes as $route) {
            if ($route->getName() === $routeName) {
                return $route->getOptions();
            }
        }

        self::fail('Route "' . $routeName . '" was not registered.');
    }

    /**
     * @return list<Route>
     */
    private function registerRoutes(bool $compiled): array
    {
        $dependencies = (new ConfigProvider(new ConsoleRegistrationPolicy(false, false)))->getDependencies();
        unset($dependencies['delegators']);

        $container = new ServiceManager($dependencies);
        $container->setService('config', [
            'routing_attributes' => [
                'classes'  => [RepeatedCanHandler::class, ClassAndMethodCanRouteHandler::class],
                'handlers' => [
                    'mode' => 'callable',
                ],
                'cache'    => [
                    'enabled' => $compiled,
                    'file'    => $this->cacheFile,
                ],
            ],
        ]);

        $collector = new RouteCollector($this->createStub(RouterInterface::class));
        $container->get(AttributeRouteProvider::class)->registerRoutes($collector);

        return $collector->getRoutes();
    }
}
