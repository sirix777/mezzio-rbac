<?php

declare(strict_types=1);

namespace SirixTest\Mezzio\Rbac\TestAsset;

use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Sirix\Mezzio\Rbac\Attribute\Can;
use Sirix\Mezzio\Routing\Attributes\Attribute\Get;

final class RepeatedCanHandler
{
    #[Get('/repeated', name: 'repeated')]
    #[Can('orders.view')]
    #[Can('orders.export', ['orderId' => 'id'])]
    public function __invoke(ServerRequestInterface $request): ResponseInterface
    {
        throw new LogicException('Not dispatched in tests: ' . $request->getMethod());
    }
}
