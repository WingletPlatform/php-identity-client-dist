<?php
declare(strict_types=1);

namespace Winglet\Identity\Client;

use Closure;
use Winglet\Client\Core\Http\RequestOptions;
use Winglet\Client\Core\Http\ServiceClient;
use Winglet\Client\Core\JsonCodec\CodecLimits;
use Winglet\Client\Core\JsonCodec\JsonCodec;
use Winglet\Client\Core\JsonCodec\JsonCodecException;
use Winglet\Client\Core\Exception\ValidationException;

/** A typed client for Identity session, registration, and service-authentication operations. */
final class IdentityClient
{
    private const RETRY_ATTEMPTS = 1;

    /** @var Closure():\DateTimeImmutable */
    private readonly Closure $clock;

    private const SESSION_SCHEMA = [
        'type' => 'object',
        'required' => ['sessionId', 'expiresAt', 'anonymous'],
        'properties' => [
            'sessionId' => ['type' => 'string'],
            'expiresAt' => ['type' => 'string'],
            'anonymous' => ['type' => 'boolean'],
            'renewalToken' => ['type' => 'string', 'nullable' => true],
        ],
    ];

    private const LOGIN_REQUEST_SCHEMA = [
        'type' => 'object',
        'required' => ['identifierType', 'identifier', 'password'],
        'properties' => [
            'identifierType' => ['type' => 'int32', 'minimum' => 0, 'maximum' => 2],
            'identifier' => ['type' => 'string'],
            'password' => ['type' => 'string'],
        ],
    ];

    private const TOKEN_RESPONSE_SCHEMA = [
        'type' => 'object',
        'required' => ['accessToken', 'sessionId', 'expiresAt', 'tokenContext', 'tenantId'],
        'properties' => [
            'accessToken' => ['type' => 'string'],
            'sessionId' => ['type' => 'string'],
            'expiresAt' => ['type' => 'string'],
            'tokenContext' => ['type' => 'string'],
            'tenantId' => ['type' => 'int64', 'nullable' => true, 'minimum' => 1],
            'renewalToken' => ['type' => 'string', 'nullable' => true],
            'legacyToken' => ['type' => 'string', 'nullable' => true],
        ],
    ];

    private const RENEW_REQUEST_SCHEMA = [
        'type' => 'object',
        'required' => ['sessionId', 'renewalToken'],
        'properties' => [
            'sessionId' => ['type' => 'string'],
            'renewalToken' => ['type' => 'string'],
            'tokenContext' => ['type' => 'string'],
            'tenantId' => ['type' => 'int64', 'nullable' => true, 'minimum' => 1],
        ],
    ];

    private const REVOKE_REQUEST_SCHEMA = [
        'type' => 'object',
        'required' => ['sessionId', 'renewalToken'],
        'properties' => [
            'sessionId' => ['type' => 'string'],
            'renewalToken' => ['type' => 'string'],
        ],
    ];

    private const IDENTITY_RESPONSE_SCHEMA = [
        'type' => 'object',
        'required' => ['identityId'],
        'properties' => ['identityId' => ['type' => 'int64', 'minimum' => 1]],
    ];

    private const SERVICE_AUTHENTICATION_REQUEST_SCHEMA = [
        'type' => 'object',
        'required' => ['serviceId', 'credential', 'audience'],
        'properties' => [
            'serviceId' => ['type' => 'string'],
            'credential' => ['type' => 'string'],
            'audience' => ['type' => 'string'],
        ],
    ];

    private const SERVICE_AUTHENTICATION_RESPONSE_SCHEMA = [
        'type' => 'object',
        'required' => ['accessToken', 'expiresAt', 'audience'],
        'properties' => [
            'accessToken' => ['type' => 'string'],
            'expiresAt' => ['type' => 'string'],
            'audience' => ['type' => 'string'],
        ],
    ];

    private const EMPTY_OBJECT_SCHEMA = ['type' => 'object', 'required' => [], 'properties' => []];

    public function __construct(
        private readonly ServiceClient $http,
        private readonly CodecLimits $codecLimits,
        ?Closure $clock = null,
    ) {
        if (PHP_INT_SIZE !== 8) {
            throw new \RuntimeException('The Identity PHP client requires a 64-bit PHP runtime.');
        }
        $this->clock = $clock ?? static fn (): \DateTimeImmutable => new \DateTimeImmutable();
    }

    /** @return array{sessionId:string,expiresAt:string,anonymous:bool,renewalToken?:string|null} */
    public function createAnonymousSession(): array
    {
        $response = $this->postJson('/api/v1/sessions/anonymous', [], self::EMPTY_OBJECT_SCHEMA, self::SESSION_SCHEMA);
        return $this->sessionResponse($response);
    }

    /** @param array{identifierType:int,identifier:string,password:string} $request
     *  @return array{accessToken:string,sessionId:string,expiresAt:string,tokenContext:string,tenantId:int|null,renewalToken?:string|null,legacyToken?:string|null}
     */
    public function login(array $request): array
    {
        $payload = $this->loginPayload($request);
        return $this->tokenResponse($this->postJson('/api/v1/sessions/login', $payload, self::LOGIN_REQUEST_SCHEMA, self::TOKEN_RESPONSE_SCHEMA));
    }

    /** @param array{sessionId?:mixed,renewalToken?:mixed,tokenContext?:mixed,tenantId?:mixed} $request
     *  @return array{accessToken:string,sessionId:string,expiresAt:string,tokenContext:string,tenantId:int|null,renewalToken?:string|null,legacyToken?:string|null}
     */
    public function renewSession(array $request): array
    {
        $payload = $this->renewalPayload($request, false);
        return $this->tokenResponse($this->postJson('/api/v1/sessions/renew', $payload, self::RENEW_REQUEST_SCHEMA, self::TOKEN_RESPONSE_SCHEMA));
    }

    /** @param array{sessionId?:mixed,renewalToken?:mixed} $request */
    public function revokeSession(array $request): void
    {
        $payload = $this->renewalPayload($request, true);
        $body = JsonCodec::encodeTyped(self::objectFromArray($payload), self::REVOKE_REQUEST_SCHEMA, $this->codecLimits);
        $this->http->request(
            'POST',
            '/api/v1/sessions/revoke',
            $body,
            new RequestOptions(
                retryAttempts: self::RETRY_ATTEMPTS,
                headers: ['Content-Type' => 'application/json'],
            ),
            $this->codecLimits->bodyBytes,
        );
    }

    /** @param array{identifierType:int,identifier:string,password:string} $request
     *  @return array{identityId:int}
     */
    public function createIdentity(array $request): array
    {
        $response = $this->postJson('/api/v1/identities', $this->loginPayload($request), self::LOGIN_REQUEST_SCHEMA, self::IDENTITY_RESPONSE_SCHEMA);
        return ['identityId' => $response->identityId];
    }

    /** Acquire the existing target-bound service-authentication token from Identity.
     *  Credentials are sent only in the POST body and are never included in client errors.
     */
    public function authenticateServiceForTarget(string $serviceId, string $credential, string $audience): ServiceAuthenticationToken
    {
        if (trim($serviceId) === '' || trim($credential) === '' || trim($audience) === '') {
            throw new \InvalidArgumentException('serviceId, credential, and audience must be non-empty strings.');
        }

        $response = $this->postJson(
            '/api/v1/service-authentication',
            ['serviceId' => $serviceId, 'credential' => $credential, 'audience' => $audience],
            self::SERVICE_AUTHENTICATION_REQUEST_SCHEMA,
            self::SERVICE_AUTHENTICATION_RESPONSE_SCHEMA,
        );
        if (!$response instanceof \stdClass) {
            throw new \UnexpectedValueException('Identity returned an invalid service-authentication response.');
        }
        $data = get_object_vars($response);
        $accessToken = $data['accessToken'] ?? null;
        $expiresAtText = $data['expiresAt'] ?? null;
        $returnedAudience = $data['audience'] ?? null;
        if (!is_string($accessToken) || trim($accessToken) === ''
            || !is_string($returnedAudience) || $returnedAudience !== $audience
            || !is_string($expiresAtText)) {
            throw new \UnexpectedValueException('Identity returned an invalid service-authentication response.');
        }

        $expiresAt = self::parseServiceAuthenticationExpiry($expiresAtText);
        if ($expiresAt <= ($this->clock)()) {
            throw new \UnexpectedValueException('Identity returned an expired service-authentication token.');
        }
        return new ServiceAuthenticationToken($accessToken, $expiresAt, $returnedAudience);
    }

    private static function parseServiceAuthenticationExpiry(string $value): \DateTimeImmutable
    {
        if (!preg_match('/^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2})$/D', $value)) {
            throw new \UnexpectedValueException('Identity returned an invalid service-authentication expiry.');
        }
        try {
            $date = new \DateTimeImmutable($value);
        } catch (\Exception $exception) {
            throw new \UnexpectedValueException('Identity returned an invalid service-authentication expiry.', 0, $exception);
        }
        $errors = \DateTimeImmutable::getLastErrors();
        if ($errors !== false && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) {
            throw new \UnexpectedValueException('Identity returned an invalid service-authentication expiry.');
        }
        return $date;
    }

    /** @param array<string,mixed> $request
     *  @return array{identifierType:int,identifier:string,password:string}
     */
    private function loginPayload(array $request): array
    {
        $this->rejectUnknownFields($request, ['identifierType', 'identifier', 'password']);
        $identifierType = $request['identifierType'] ?? null;
        $identifier = $request['identifier'] ?? null;
        $password = $request['password'] ?? null;
        if (!is_int($identifierType) || !in_array($identifierType, [0, 1, 2], true)) {
            throw new \InvalidArgumentException('identifierType must be the declared Identity enum value 0, 1, or 2.');
        }
        if (!is_string($identifier) || !is_string($password)) {
            throw new \InvalidArgumentException('identifier and password must be strings.');
        }
        return ['identifierType' => $identifierType, 'identifier' => $identifier, 'password' => $password];
    }

    /** @param array<string,mixed> $request
     *  @return array<string,mixed>
     */
    private function renewalPayload(array $request, bool $revoke): array
    {
        $fields = $revoke ? ['sessionId', 'renewalToken'] : ['sessionId', 'renewalToken', 'tokenContext', 'tenantId'];
        $this->rejectUnknownFields($request, $fields);
        $sessionId = $request['sessionId'] ?? null;
        $renewalToken = $request['renewalToken'] ?? null;
        if (!is_string($sessionId) || $sessionId === '' || !is_string($renewalToken) || $renewalToken === '') {
            throw new \InvalidArgumentException('sessionId and renewalToken must be non-empty strings.');
        }

        $payload = ['sessionId' => $sessionId, 'renewalToken' => $renewalToken];
        if (!$revoke && array_key_exists('tokenContext', $request)) {
            $context = $request['tokenContext'];
            if (!is_string($context) || !in_array($context, ['global', 'tenant'], true)) {
                throw new \InvalidArgumentException('tokenContext must be global or tenant.');
            }
            $payload['tokenContext'] = $context;
        }
        if (!$revoke && array_key_exists('tenantId', $request)) {
            $tenantId = $request['tenantId'];
            if ($tenantId !== null && (!is_int($tenantId) || $tenantId < 1)) {
                throw new \InvalidArgumentException('tenantId must be null or a positive signed Int64.');
            }
            $payload['tenantId'] = $tenantId;
        }
        return $payload;
    }

    /**
     * @param array<string,mixed> $request
     * @param array<array-key,string> $allowed
     */
    private function rejectUnknownFields(array $request, array $allowed): void
    {
        foreach (array_keys($request) as $key) {
            if (!in_array($key, $allowed, true)) {
                throw new \InvalidArgumentException('Unexpected request field.');
            }
        }
    }

    /** @return array{sessionId:string,expiresAt:string,anonymous:bool,renewalToken?:string|null} */
    private function sessionResponse(mixed $response): array
    {
        if (!$response instanceof \stdClass) {
            throw new \UnexpectedValueException('Identity returned an invalid session response.');
        }
        $result = get_object_vars($response);
        if (!is_string($result['sessionId'] ?? null)
            || !is_string($result['expiresAt'] ?? null)
            || !is_bool($result['anonymous'] ?? null)) {
            throw new \UnexpectedValueException('Identity returned an invalid session response.');
        }
        return $result;
    }

    /** @return array{accessToken:string,sessionId:string,expiresAt:string,tokenContext:string,tenantId:int|null,renewalToken?:string|null,legacyToken?:string|null} */
    private function tokenResponse(mixed $response): array
    {
        if (!$response instanceof \stdClass) {
            throw new \UnexpectedValueException('Identity returned an invalid token response.');
        }
        $result = get_object_vars($response);
        if (!is_string($result['tokenContext'] ?? null)
            || !in_array($result['tokenContext'], ['global', 'tenant'], true)) {
            throw new \UnexpectedValueException('Identity returned an invalid token response.');
        }
        /** @var array{accessToken:string,sessionId:string,expiresAt:string,tokenContext:string,tenantId:int|null,renewalToken?:string|null,legacyToken?:string|null} $result */
        return $result;
    }

    /** @param array<string,mixed> $payload
     *  @param array<string,mixed> $requestSchema
     *  @param array<string,mixed> $responseSchema
     */
    private function postJson(string $path, array $payload, array $requestSchema, array $responseSchema): mixed
    {
        try {
            $body = JsonCodec::encodeTyped(self::objectFromArray($payload), $requestSchema, $this->codecLimits);
        } catch (JsonCodecException $exception) {
            throw new ValidationException('Invalid Identity JSON request: ' . $exception->getMessage(), 0, $exception);
        }

        $response = $this->http->request(
            'POST',
            $path,
            $body,
            new RequestOptions(
                retryAttempts: self::RETRY_ATTEMPTS,
                headers: ['Content-Type' => 'application/json'],
            ),
            $this->codecLimits->bodyBytes,
        );
        try {
            return JsonCodec::decodeTyped($this->readResponseBody($response), $responseSchema, $this->codecLimits);
        } catch (JsonCodecException $exception) {
            throw new ValidationException('Invalid Identity typed JSON response: ' . $exception->getMessage(), 0, $exception);
        }
    }

    private function readResponseBody(\Psr\Http\Message\ResponseInterface $response): string
    {
        $stream = $response->getBody();
        $size = $stream->getSize();
        if ($size !== null && $size > $this->codecLimits->bodyBytes) {
            throw new ValidationException('Typed JSON response body byte limit exceeded.');
        }
        if (!$stream->isReadable()) {
            throw new ValidationException('Typed JSON response stream is not readable.');
        }
        $body = '';
        while (!$stream->eof()) {
            try {
                $chunk = $stream->read(8192);
            } catch (\Throwable $exception) {
                throw new ValidationException('Unable to read typed JSON response stream.', 0, $exception);
            }
            if ($chunk === '' || strlen($chunk) > $this->codecLimits->bodyBytes - strlen($body)) {
                throw new ValidationException('Typed JSON response body byte limit exceeded or stream made no progress.');
            }
            $body .= $chunk;
        }
        return $body;
    }

    /** @param array<string,mixed> $values */
    private static function objectFromArray(array $values): \stdClass
    {
        $object = new \stdClass();
        foreach ($values as $key => $value) {
            $object->{$key} = $value;
        }
        return $object;
    }
}
