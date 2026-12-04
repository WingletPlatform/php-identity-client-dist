<?php
declare(strict_types=1);

namespace Winglet\Identity\Client;

/** Typed response from Identity's existing target-bound service-authentication operation. */
final class ServiceAuthenticationToken
{
    public function __construct(
        public readonly string $accessToken,
        public readonly \DateTimeImmutable $expiresAt,
        public readonly string $audience,
    ) {}
}
