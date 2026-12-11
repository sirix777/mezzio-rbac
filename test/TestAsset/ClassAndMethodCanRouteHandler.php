<?php

declare(strict_types=1);

namespace SirixTest\Mezzio\Rbac\TestAsset;

use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Sirix\Mezzio\Rbac\Attribute\Can;
use Sirix\Mezzio\Routing\Attributes\Attribute\Get;

#[Can('admin.access')]
final class ClassAndMethodCanRouteHandler
{
    #[Get('/admin/orders', name: 'admin.orders')]
    #[Can('orders.view')]
    public function list(ServerRequestInterface $request): ResponseInterface
    {
        throw new LogicException('Not dispatched in tests: ' . $request->getMethod());
    }
}
