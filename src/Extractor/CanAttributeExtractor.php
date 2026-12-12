<?php

declare(strict_types=1);

namespace Sirix\Mezzio\Rbac\Extractor;

use ReflectionAttribute;
use ReflectionClass;
use ReflectionMethod;
use Sirix\Mezzio\Rbac\Attribute\Can;

/**
 * @deprecated since 2.2.0, will be removed in 3.0. Its "method attributes replace class attributes"
 *             lookup does not reflect route authorization, where every applicable #[Can] is required.
 */
final class CanAttributeExtractor
{
    /**
     * @var array<string, list<Can>>
     */
    private array $cache = [];

    /**
     * @param class-string $className
     *
     * @return list<Can>
     */
    public function extractForMethod(string $className, string $methodName): array
    {
        $cacheKey = $className . '::' . $methodName;
        if (isset($this->cache[$cacheKey])) {
            return $this->cache[$cacheKey];
        }

        $reflectionMethod = new ReflectionMethod($className, $methodName);
        $attributes       = $this->extractCanAttributes($reflectionMethod);

        if ([] === $attributes) {
            $reflectionClass = new ReflectionClass($className);
            $attributes      = $this->extractCanAttributes($reflectionClass);
        }

        return $this->cache[$cacheKey] = $attributes;
    }

    /**
     * @param class-string $className
     *
     * @return list<Can>
     */
    public function extractForClass(string $className): array
    {
        $cacheKey = $className . '::*';
        if (isset($this->cache[$cacheKey])) {
            return $this->cache[$cacheKey];
        }

        $reflectionClass = new ReflectionClass($className);

        return $this->cache[$cacheKey] = $this->extractCanAttributes($reflectionClass);
    }

    /**
     * @param ReflectionClass<object>|ReflectionMethod $reflection
     *
     * @return list<Can>
     */
    private function extractCanAttributes(ReflectionClass|ReflectionMethod $reflection): array
    {
        $attributes = [];

        foreach ($reflection->getAttributes(Can::class, ReflectionAttribute::IS_INSTANCEOF) as $attribute) {
            $attributes[] = $attribute->newInstance();
        }

        return $attributes;
    }
}
