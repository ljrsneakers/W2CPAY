<?php
declare(strict_types=1);

namespace W2CPay;

final class WebhookException extends \RuntimeException {}

final readonly class VerifiedWebhook
{
    /** @param array<string,mixed> $payload */
    public function __construct(
        public string $event,
        public string $deliveryId,
        public string $eventId,
        public int $invoiceVersion,
        public int $secretVersion,
        public string $rawBodySha256,
        public array $payload,
    ) {}
}

final class WebhookVerifier
{
    private const MAX_WEBHOOK_BODY_BYTES = 131072;
    private const MAX_SAFE_INVOICE_VERSION = 9007199254740991;
    private const MAX_WEBHOOK_SECRET_VERSION = 4294967295;
    private const MAX_WEBHOOK_JSON_DEPTH = 32;
    private const WEBHOOK_TOP_LEVEL_KEYS = ['created_at', 'data', 'id', 'type'];

    private const HEADERS = [
        'x-w2cpay-event', 'x-w2cpay-delivery', 'x-w2cpay-timestamp',
        'x-w2cpay-signature', 'x-w2cpay-webhook-version', 'x-w2cpay-secret-version',
    ];

    /**
     * @param array<string,string|list<string>> $headers Values must preserve duplicates.
     * @param callable(int):?string $secretForVersion Return only the selected current/grace
     *        canonical 43-character unpadded base64url Webhook Secret. Versions
     *        are constrained to the platform uint32 range before resolution.
     */
    public function verify(array $headers, string $rawBody, callable $secretForVersion, ?int $now = null): VerifiedWebhook
    {
        if (strlen($rawBody) > self::MAX_WEBHOOK_BODY_BYTES) {
            throw new WebhookException('body too large');
        }
        $normalized = [];
        foreach ($headers as $name => $value) {
            $key = strtolower($name);
            if (!in_array($key, self::HEADERS, true)) {
                continue;
            }
            if (isset($normalized[$key]) || is_array($value) && count($value) !== 1) {
                throw new WebhookException('duplicate webhook header');
            }
            $scalar = is_array($value) ? ($value[0] ?? '') : $value;
            if ($scalar === '' || trim($scalar) !== $scalar || str_contains($scalar, ',') || preg_match('/[\x00-\x1f\x7f]/', $scalar)) {
                throw new WebhookException('invalid webhook header');
            }
            $normalized[$key] = $scalar;
        }
        foreach (self::HEADERS as $required) {
            if (!isset($normalized[$required])) {
                throw new WebhookException('missing webhook header');
            }
        }
        if ($normalized['x-w2cpay-webhook-version'] !== '2026-07-28') {
            throw new WebhookException('unsupported webhook version');
        }
        if (!preg_match('/^[0-9]{10}$/D', $normalized['x-w2cpay-timestamp'])) {
            throw new WebhookException('invalid timestamp');
        }
        $timestamp = (int)$normalized['x-w2cpay-timestamp'];
        if (abs(($now ?? time()) - $timestamp) > 300) {
            throw new WebhookException('stale webhook');
        }
        if (!preg_match('/^[1-9][0-9]{0,9}$/D', $normalized['x-w2cpay-secret-version']) ||
            (int)$normalized['x-w2cpay-secret-version'] > self::MAX_WEBHOOK_SECRET_VERSION) {
            throw new WebhookException('invalid secret version');
        }
        $secretVersion = (int)$normalized['x-w2cpay-secret-version'];
        $encodedSecret = $secretForVersion($secretVersion);
        $secret = self::decodeWebhookSecret($encodedSecret);
        $expected = 'v1=' . hash_hmac('sha256', $normalized['x-w2cpay-timestamp'] . '.' . $rawBody, $secret);
        if (function_exists('sodium_memzero')) {
            sodium_memzero($secret);
        }
        if (!preg_match('/^v1=[0-9a-f]{64}$/D', $normalized['x-w2cpay-signature']) ||
            !hash_equals($expected, $normalized['x-w2cpay-signature'])) {
            throw new WebhookException('invalid signature');
        }
        self::assertUniqueJSONKeys($rawBody);
        try {
            // The duplicate/depth scanner owns the 32-level protocol ceiling.
            // A slightly larger decoder ceiling avoids off-by-one differences
            // in PHP's internal root-container accounting.
            $payload = json_decode($rawBody, true, 64, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException $e) {
            throw new WebhookException('invalid JSON', 0, $e);
        }
        if (!is_array($payload) || array_is_list($payload)) {
            throw new WebhookException('invalid payload');
        }
        $event = self::requiredString($payload, 'type');
        $eventId = self::requiredString($payload, 'id');
        $data = $payload['data'] ?? null;
        $version = is_array($data) ? ($data['invoice_version'] ?? null) : null;
        $topLevelKeys = array_keys($payload);
        sort($topLevelKeys, SORT_STRING);
        if ($topLevelKeys !== self::WEBHOOK_TOP_LEVEL_KEYS ||
            !self::validCreatedAt($payload['created_at'] ?? null) ||
            !is_array($data) || array_is_list($data) ||
            array_key_exists('delivery_id', $data) ||
            array_key_exists('cumulative_funding_contract_version', $data) ||
            !preg_match('/^evt_[0-9a-f]{32}$/D', $eventId) ||
            !preg_match('/^whd_[0-9a-f]{32}$/D', $normalized['x-w2cpay-delivery']) ||
            !is_int($version) || $version < 1 || $version > self::MAX_SAFE_INVOICE_VERSION ||
            $event !== $normalized['x-w2cpay-event']) {
            throw new WebhookException('header/payload mismatch');
        }
        return new VerifiedWebhook($event, $normalized['x-w2cpay-delivery'], $eventId, $version, $secretVersion, hash('sha256', $rawBody), $payload);
    }

    private static function validCreatedAt(mixed $value): bool
    {
        if (!is_string($value) || !preg_match(
            '/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{1,6})Z$/D',
            $value,
            $parts,
        )) {
            return false;
        }
        $year = (int)$parts[1];
        $month = (int)$parts[2];
        $day = (int)$parts[3];
        $hour = (int)$parts[4];
        $minute = (int)$parts[5];
        $second = (int)$parts[6];
        return $year >= 1 && $month >= 1 && $month <= 12 &&
            $hour <= 23 && $minute <= 59 && $second <= 59 &&
            checkdate($month, $day, $year);
    }

    /**
     * Parse the complete JSON grammar before json_decode so duplicate object
     * names cannot be silently overwritten. Object names are decoded before
     * comparison, therefore `id` and `\u0069d` are the same key.
     */
    private static function assertUniqueJSONKeys(string $raw): void
    {
        $offset = 0;
        self::skipJSONWhitespace($raw, $offset);
        self::scanJSONValue($raw, $offset, 1);
        self::skipJSONWhitespace($raw, $offset);
        if ($offset !== strlen($raw)) {
            throw new WebhookException('invalid JSON');
        }
    }

    private static function scanJSONValue(string $raw, int &$offset, int $depth): void
    {
        self::skipJSONWhitespace($raw, $offset);
        $length = strlen($raw);
        $character = $offset < $length ? $raw[$offset] : '';
        if ($character === '{') {
            if ($depth > self::MAX_WEBHOOK_JSON_DEPTH) {
                throw new WebhookException('webhook JSON is too deep');
            }
            ++$offset;
            self::skipJSONWhitespace($raw, $offset);
            $keys = [];
            if ($offset < $length && $raw[$offset] === '}') {
                ++$offset;
                return;
            }
            while ($offset < $length) {
                $encodedKey = self::scanJSONString($raw, $offset);
                try {
                    $key = json_decode($encodedKey, true, 2, JSON_THROW_ON_ERROR);
                } catch (\JsonException $e) {
                    throw new WebhookException('invalid JSON object key', 0, $e);
                }
                if (!is_string($key)) {
                    throw new WebhookException('invalid JSON object key');
                }
                if (array_key_exists($key, $keys)) {
                    throw new WebhookException('duplicate webhook JSON key');
                }
                $keys[$key] = true;
                self::skipJSONWhitespace($raw, $offset);
                if ($offset >= $length || $raw[$offset] !== ':') {
                    throw new WebhookException('invalid JSON');
                }
                ++$offset;
                self::scanJSONValue($raw, $offset, $depth + 1);
                self::skipJSONWhitespace($raw, $offset);
                if ($offset < $length && $raw[$offset] === '}') {
                    ++$offset;
                    return;
                }
                if ($offset >= $length || $raw[$offset] !== ',') {
                    throw new WebhookException('invalid JSON');
                }
                ++$offset;
                self::skipJSONWhitespace($raw, $offset);
            }
            throw new WebhookException('invalid JSON');
        }
        if ($character === '[') {
            if ($depth > self::MAX_WEBHOOK_JSON_DEPTH) {
                throw new WebhookException('webhook JSON is too deep');
            }
            ++$offset;
            self::skipJSONWhitespace($raw, $offset);
            if ($offset < $length && $raw[$offset] === ']') {
                ++$offset;
                return;
            }
            while ($offset < $length) {
                self::scanJSONValue($raw, $offset, $depth + 1);
                self::skipJSONWhitespace($raw, $offset);
                if ($offset < $length && $raw[$offset] === ']') {
                    ++$offset;
                    return;
                }
                if ($offset >= $length || $raw[$offset] !== ',') {
                    throw new WebhookException('invalid JSON');
                }
                ++$offset;
            }
            throw new WebhookException('invalid JSON');
        }
        if ($character === '"') {
            self::scanJSONString($raw, $offset);
            return;
        }
        foreach (['true', 'false', 'null'] as $literal) {
            if (substr_compare($raw, $literal, $offset, strlen($literal)) === 0) {
                $offset += strlen($literal);
                return;
            }
        }
        self::scanJSONNumber($raw, $offset);
    }

    private static function scanJSONString(string $raw, int &$offset): string
    {
        $length = strlen($raw);
        if ($offset >= $length || $raw[$offset] !== '"') {
            throw new WebhookException('invalid JSON string');
        }
        $start = $offset++;
        while ($offset < $length) {
            $character = $raw[$offset++];
            if ($character === '"') {
                return substr($raw, $start, $offset - $start);
            }
            if (ord($character) < 0x20) {
                throw new WebhookException('invalid JSON string');
            }
            if ($character !== '\\') {
                continue;
            }
            if ($offset >= $length) {
                throw new WebhookException('invalid JSON string');
            }
            $escape = $raw[$offset++];
            if (str_contains('"\\/bfnrt', $escape)) {
                continue;
            }
            if ($escape !== 'u' || $offset + 4 > $length ||
                !ctype_xdigit(substr($raw, $offset, 4))) {
                throw new WebhookException('invalid JSON string');
            }
            $offset += 4;
        }
        throw new WebhookException('invalid JSON string');
    }

    private static function scanJSONNumber(string $raw, int &$offset): void
    {
        $length = strlen($raw);
        if ($offset < $length && $raw[$offset] === '-') {
            ++$offset;
        }
        if ($offset < $length && $raw[$offset] === '0') {
            ++$offset;
            if ($offset < $length && self::isJSONDigit($raw[$offset])) {
                throw new WebhookException('invalid JSON number');
            }
        } else {
            if ($offset >= $length || $raw[$offset] < '1' || $raw[$offset] > '9') {
                throw new WebhookException('invalid JSON number');
            }
            while ($offset < $length && self::isJSONDigit($raw[$offset])) {
                ++$offset;
            }
        }
        if ($offset < $length && $raw[$offset] === '.') {
            ++$offset;
            if ($offset >= $length || !self::isJSONDigit($raw[$offset])) {
                throw new WebhookException('invalid JSON number');
            }
            while ($offset < $length && self::isJSONDigit($raw[$offset])) {
                ++$offset;
            }
        }
        if ($offset < $length && ($raw[$offset] === 'e' || $raw[$offset] === 'E')) {
            ++$offset;
            if ($offset < $length && ($raw[$offset] === '+' || $raw[$offset] === '-')) {
                ++$offset;
            }
            if ($offset >= $length || !self::isJSONDigit($raw[$offset])) {
                throw new WebhookException('invalid JSON number');
            }
            while ($offset < $length && self::isJSONDigit($raw[$offset])) {
                ++$offset;
            }
        }
    }

    private static function skipJSONWhitespace(string $raw, int &$offset): void
    {
        $length = strlen($raw);
        while ($offset < $length && str_contains(" \t\r\n", $raw[$offset])) {
            ++$offset;
        }
    }

    private static function isJSONDigit(string $character): bool
    {
        return $character >= '0' && $character <= '9';
    }

    /** @param array<string,mixed> $payload */
    private static function requiredString(array $payload, string $key): string
    {
        $value = $payload[$key] ?? null;
        if (!is_string($value) || $value === '' || strlen($value) > 160) {
            throw new WebhookException('invalid payload identifier');
        }
        return $value;
    }

    private static function decodeWebhookSecret(mixed $encoded): string
    {
        if (!is_string($encoded) || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $encoded)) {
            throw new WebhookException('unknown secret version');
        }
        $decoded = base64_decode(strtr($encoded, '-_', '+/') . '=', true);
        if (!is_string($decoded) || strlen($decoded) !== 32 ||
            rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=') !== $encoded) {
            throw new WebhookException('unknown secret version');
        }
        return $decoded;
    }
}
